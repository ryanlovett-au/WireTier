<?php

use App\Http\Middleware\RestrictStandbyNode;
use App\Mail\StandbySignInFailures;
use App\Mail\ZerotierVersionMismatch;
use App\Models\AuditLog;
use App\Models\User;
use App\Providers\NodeServiceProvider;
use App\Services\Node\DatabaseDumper;
use App\Services\Node\FinalCopyFailedException;
use App\Services\Node\NodeException;
use App\Services\Node\NodeHelper;
use App\Services\Node\NodeManager;
use App\Services\Node\NodeState;
use App\Services\Node\PeerUnreachableException;
use App\Services\Node\SwitchOverLauncher;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Sleep;
use Livewire\Livewire;
use Symfony\Component\HttpKernel\Exception\HttpException;

/*
 * Primary/standby failover. The root helper is faked throughout: these tests
 * cover the decisions WireTier makes, not the helper's own work as root.
 */

/** Give this test its own node state directory, optionally with a role. */
function useNode(array $state = []): NodeState
{
    $directory = sys_get_temp_dir().'/wiretier-node-test-'.bin2hex(random_bytes(6));

    config([
        'wiretier.node.state_path' => $directory,
        'wiretier.node.helper' => base_path('bin/wiretier-node'),
    ]);
    app()->forgetInstance(NodeState::class);

    $node = app(NodeState::class);

    if ($state !== []) {
        $node->put($state);
    }

    return $node;
}

/**
 * Fake the root helper: command word => reply array, or a string for a
 * failure. Each call is noted, in order, for ranHelper() and helperCalls().
 */
function fakeHelper(array $replies): void
{
    $replies += ['status' => ['helper_version' => NodeHelper::VERSION, 'zerotier_active' => false, 'zerotier_enabled' => false, 'peer_host' => '10.0.0.2', 'peer_port' => 22, 'snapshot_at' => null]];

    Process::fake(collect($replies)->mapWithKeys(fn ($reply, $command) => [
        // Symfony quotes each argument: 'sudo' '-n' '/path/wiretier-node' 'status'
        "*wiretier-node' '".$command."'" => function () use ($reply, $command) {
            $GLOBALS['wiretierHelperCalls'][] = $command;
            $reply = $reply instanceof Closure ? $reply() : $reply;

            return is_string($reply)
                ? Process::result(errorOutput: 'wiretier-node: '.$reply, exitCode: 1)
                : Process::result(output: json_encode($reply));
        },
    ])->all());
}

/** @return list<string> the helper commands run so far, in order */
function helperCalls(): array
{
    return $GLOBALS['wiretierHelperCalls'] ?? [];
}

function peerReply(?string $role, int $generation = 1, bool $zerotier = false, ?int $promotedAt = null, mixed $version = '1.16.2'): array
{
    return [
        'node' => $role ? ['role' => $role, 'name' => 'other', 'generation' => $generation, 'promoted_at' => $promotedAt] : null,
        'zerotier_active' => $zerotier,
        'zerotier_version' => $version,
        'sync_pubkey' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTestsOnlyFakeKeyForTestsOnly00000000',
    ];
}

/** Place a received copy in the standby's inbox. */
function receiveSnapshot(NodeState $node, int $generation = 1, ?int $receivedAt = null, bool $withDump = true): void
{
    File::ensureDirectoryExists($node->path('inbox'));
    File::put($node->path('inbox/meta.json'), json_encode(['role' => 'primary', 'name' => 'other', 'generation' => $generation]));
    File::put($node->path('inbox/received_at'), (string) ($receivedAt ?? now()->timestamp));

    if ($withDump) {
        File::put($node->path('inbox/wiretier.sql.gz'), 'dump');
    }
}

/** Swap in a dumper that records what it was asked to do. */
function fakeDumper(): object
{
    $dumper = new class extends DatabaseDumper
    {
        public array $calls = [];

        public function dump(string $path): void
        {
            $this->calls[] = 'dump';
            File::ensureDirectoryExists(dirname($path));
            File::put($path, 'dump');
        }

        public function import(string $path): void
        {
            $this->calls[] = 'import';
        }
    };

    app()->instance(DatabaseDumper::class, $dumper);

    return $dumper;
}

function ranHelper(string $command): bool
{
    return in_array($command, helperCalls(), true);
}

beforeEach(function () {
    $this->node = useNode();
    $GLOBALS['wiretierHelperCalls'] = [];

    // A helper call no test has faked must fail the test, never reach sudo.
    Process::preventStrayProcesses();
});

afterEach(function () {
    File::deleteDirectory(config('wiretier.node.state_path'));
    NodeServiceProvider::usePrimaryConfig();
});

// ─── Role and health check ───────────────────────────────────────

test('a node with no state file is standalone and healthy', function () {
    expect($this->node->isStandalone())->toBeTrue();

    $this->get('/up')->assertOk()->assertSee('OK');
});

test('the health check is healthy on the primary and unhealthy on the standby', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    $this->get('/up')->assertOk();

    useNode(['role' => 'standby']);
    $this->get('/up')->assertStatus(503)->assertSee('STANDBY');
});

test('an unreadable state file is an error, not a healthy standalone node', function () {
    File::ensureDirectoryExists($this->node->directory());
    File::put($this->node->path(), '{"role": "prim');
    $this->node->refresh();

    $this->get('/up')->assertStatus(500);
});

test('the status file shared with the other node leaves out private fields', function () {
    $node = useNode(['role' => 'primary', 'name' => 'a', 'generation' => 4, 'operator_email' => 'operator@standby.local', 'peer' => ['reachable' => true]]);

    expect(json_decode(File::get($node->path('status.json')), true))
        ->toBe(['role' => 'primary', 'name' => 'a', 'generation' => 4]);
});

test('standby mode moves the app onto its local database, sessions and cache', function () {
    $before = config('database.default');

    NodeServiceProvider::useStandbyConfig();

    expect(config('database.default'))->toBe('standby');
    expect(config('session.driver'))->toBe('file');
    expect(config('queue.default'))->toBe('sync');
    expect(NodeServiceProvider::primaryConnection())->toBe($before);

    NodeServiceProvider::usePrimaryConfig();

    expect(config('database.default'))->toBe($before);
});

// ─── A standby serves nothing but sign-in and the failover page ──

test('a standby redirects app pages to the failover page and refuses everything else', function () {
    useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    $user = User::factory()->create();

    $this->get('/login')->assertOk()->assertSee('This node is on standby');
    $this->get('/register')->assertRedirect(route('node.console'));
    $this->post('/register', ['name' => 'x', 'email' => 'x@example.com', 'password' => 'password', 'password_confirmation' => 'password'])->assertStatus(503);
    $this->post('/forgot-password', ['email' => 'x@example.com'])->assertStatus(503);

    $this->actingAs($user)->get('/dashboard')->assertRedirect(route('node.console'));
    $this->actingAs($user)->get('/settings/profile')->assertRedirect(route('node.console'));

    expect(User::where('email', 'x@example.com')->exists())->toBeFalse();
});

test('a standby accepts page updates for the failover page only', function () {
    useNode(['role' => 'standby']);

    $send = function (string $component) {
        $request = Request::create('/livewire/update', 'POST', ['components' => [['snapshot' => json_encode(['memo' => ['name' => $component]])]]]);
        $request->setRouteResolver(fn () => app('router')->getRoutes()->getByName('livewire.update'));

        return app(RestrictStandbyNode::class)->handle($request, fn () => response('passed'));
    };

    expect($send('pages::node')->getContent())->toBe('passed');
    expect(fn () => $send('pages::zerotier.tokens'))->toThrow(HttpException::class);
});

test('a primary and a standalone node serve the app as usual', function () {
    $user = User::factory()->create();

    $this->actingAs($user)->get('/dashboard')->assertOk();

    useNode(['role' => 'primary', 'generation' => 1]);
    $this->actingAs($user)->get('/dashboard')->assertOk();
});

// ─── Who may use the failover page ───────────────────────────────

test('the failover page is for system admins on a primary or standalone node', function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);
    config(['wiretier.node.helper' => '/nonexistent/wiretier-node']);

    Livewire::actingAs(User::where('email', 'superadmin@security-test.local')->first())
        ->test('pages::node')->assertOk()->assertSee('Set up a standby node');

    Livewire::actingAs(User::where('email', 'alpha-admin@security-test.local')->first())
        ->test('pages::node')->assertForbidden();
});

test('on a standby the failover page is for the standby operator only', function () {
    useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    fakeHelper([]);

    Livewire::actingAs(User::factory()->create(['email' => 'operator@standby.local']))
        ->test('pages::node')->assertOk()->assertSee('Promote this node to primary');

    Livewire::actingAs(User::factory()->create())->test('pages::node')->assertForbidden();
});

// ─── Checking the other node ─────────────────────────────────────

test('checking the other node records what it reported', function () {
    $node = useNode(['role' => 'standby']);
    fakeHelper(['peer-status' => peerReply('primary', generation: 3, zerotier: true)]);

    $peer = app(NodeManager::class)->checkPeer();

    expect($peer)->toMatchArray(['reachable' => true, 'role' => 'primary', 'generation' => 3, 'zerotier_active' => true]);
    expect($node->refresh()->get('peer.role'))->toBe('primary');
});

test('an unreachable other node is recorded with the reason', function () {
    useNode(['role' => 'standby']);
    fakeHelper(['peer-status' => 'the other node (10.0.0.2) could not be reached over SSH']);

    $peer = app(NodeManager::class)->checkPeer();

    expect($peer['reachable'])->toBeFalse();
    expect($peer['error'])->toBe('The other node (10.0.0.2) could not be reached over SSH.');
});

// ─── Promotion ───────────────────────────────────────────────────

test('a standby with no copy cannot be promoted', function () {
    useNode(['role' => 'standby']);
    fakeHelper(['peer-status' => 'unreachable']);

    expect(fn () => app(NodeManager::class)->promote(peerConfirmedDown: true))
        ->toThrow(NodeException::class, 'No copy has arrived');
});

test('promotion is refused while the other node is running, even if confirmed down', function (array $reply) {
    $node = useNode(['role' => 'standby']);
    receiveSnapshot($node);
    $dumper = fakeDumper();
    fakeHelper(['peer-status' => $reply, 'activate' => ['activated' => true]]);

    expect(fn () => app(NodeManager::class)->promote(peerConfirmedDown: true))
        ->toThrow(NodeException::class, 'still running as primary');

    expect($node->refresh()->isStandby())->toBeTrue();
    expect($dumper->calls)->toBe([]);
    expect(ranHelper('activate'))->toBeFalse();
})->with([
    'it says it is primary' => [peerReply('primary', zerotier: true)],
    'it says standby but ZeroTier is running' => [peerReply('standby', zerotier: true)],
    'it says primary with ZeroTier stopped' => [peerReply('primary', zerotier: false)],
]);

test('an unreachable other node needs a person to confirm before promotion', function () {
    $node = useNode(['role' => 'standby']);
    receiveSnapshot($node);
    $dumper = fakeDumper();
    fakeHelper(['peer-status' => 'unreachable', 'activate' => ['activated' => true]]);

    expect(fn () => app(NodeManager::class)->promote())->toThrow(PeerUnreachableException::class);
    expect($node->refresh()->isStandby())->toBeTrue();
    expect($dumper->calls)->toBe([]);
});

test('a confirmed promotion imports the copy, starts ZeroTier and becomes primary', function () {
    $node = useNode(['role' => 'standby', 'generation' => 0, 'name' => 'b']);
    receiveSnapshot($node, generation: 4);
    $dumper = fakeDumper();
    fakeHelper(['peer-status' => 'unreachable', 'activate' => ['activated' => true]]);

    app(NodeManager::class)->promote(peerConfirmedDown: true, by: 'operator@standby.local');

    expect($dumper->calls)->toBe(['import']);
    expect(ranHelper('activate'))->toBeTrue();
    expect($node->refresh()->isPrimary())->toBeTrue();
    expect($node->generation())->toBe(5);

    $entry = AuditLog::where('action', 'node.promoted')->first();
    expect($entry->details)->toMatchArray(['by' => 'operator@standby.local', 'generation' => 5, 'confirmed_down_by_operator' => true]);
});

test('a planned switchover promotes without extra confirmation once the other node has stepped down', function () {
    $node = useNode(['role' => 'standby', 'generation' => 0]);
    receiveSnapshot($node, generation: 2);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby', generation: 2), 'activate' => ['activated' => true]]);

    app(NodeManager::class)->promote();

    expect($node->refresh()->isPrimary())->toBeTrue();
    expect($node->generation())->toBe(3);
});

test('a node that stepped down and was never replaced resumes from its own data', function () {
    $node = useNode(['role' => 'standby', 'generation' => 2, 'demoted_at' => now()->timestamp]);
    // A copy from before it last stepped down is older than its own data.
    receiveSnapshot($node, generation: 1, receivedAt: now()->subHour()->timestamp);
    $dumper = fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby', generation: 2), 'zt-start' => ['zerotier_active' => true], 'activate' => ['activated' => true]]);

    app(NodeManager::class)->promote();

    expect($dumper->calls)->toBe([]);
    expect(ranHelper('activate'))->toBeFalse();
    expect(ranHelper('zt-start'))->toBeTrue();
    expect($node->refresh()->generation())->toBe(3);
});

test('a promotion that cannot start ZeroTier leaves the node on standby', function () {
    $node = useNode(['role' => 'standby']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby'), 'activate' => 'ZeroTier did not start']);

    expect(fn () => app(NodeManager::class)->promote())->toThrow(NodeException::class, 'ZeroTier did not start');
    expect($node->refresh()->isStandby())->toBeTrue();
    expect(AuditLog::where('action', 'node.promoted')->exists())->toBeFalse();
});

// ─── Stepping down ───────────────────────────────────────────────

/** A primary whose standby sign-in exists, as the install command leaves it. */
function primaryReadyToStepDown(): NodeState
{
    $node = useNode();
    $database = $node->directory().'-standby.sqlite';
    config(['database.connections.standby.database' => $database]);

    test()->artisan('node:init', ['--role' => 'primary'])->assertSuccessful();

    return $node->refresh();
}

afterEach(function () {
    @unlink(config('wiretier.node.state_path').'-standby.sqlite');
    DB::purge('standby');
});

test('stepping down stops ZeroTier, sends a final copy and goes to standby', function () {
    $node = primaryReadyToStepDown();
    $dumper = fakeDumper();
    fakeHelper([
        'peer-status' => peerReply('standby'),
        'zt-stop' => ['zerotier_active' => false],
        'push' => ['pushed' => true, 'included_dump' => true],
        'deactivate' => ['deactivated' => true],
    ]);

    app(NodeManager::class)->demote(by: 'admin@example.com');

    expect($dumper->calls)->toBe(['dump']);
    expect(ranHelper('zt-stop'))->toBeTrue();
    expect(ranHelper('push'))->toBeTrue();
    expect(ranHelper('deactivate'))->toBeTrue();
    expect($node->refresh()->isStandby())->toBeTrue();
    expect($node->get('demoted_at'))->toBeInt();
    expect(AuditLog::where('action', 'node.demoted')->first()->details)->toMatchArray(['by' => 'admin@example.com', 'without_final_copy' => false]);
});

test('ZeroTier is stopped before the final copy is taken', function () {
    primaryReadyToStepDown();
    fakeDumper();
    fakeHelper(['zt-stop' => ['zerotier_active' => false], 'push' => ['pushed' => true, 'included_dump' => true], 'deactivate' => ['deactivated' => true]]);

    app(NodeManager::class)->demote();

    $order = array_values(array_intersect(helperCalls(), ['zt-stop', 'push', 'deactivate']));

    expect($order)->toBe(['zt-stop', 'push', 'deactivate']);
});

test('if the final copy cannot be sent the node stays primary and ZeroTier is started again', function () {
    $node = primaryReadyToStepDown();
    fakeDumper();
    fakeHelper(['zt-stop' => ['zerotier_active' => false], 'push' => 'sending the copy to 10.0.0.2 failed', 'zt-start' => ['zerotier_active' => true]]);

    expect(fn () => app(NodeManager::class)->demote())->toThrow(FinalCopyFailedException::class);

    expect(ranHelper('zt-start'))->toBeTrue();
    expect(ranHelper('deactivate'))->toBeFalse();
    expect($node->refresh()->isPrimary())->toBeTrue();
    expect(AuditLog::where('action', 'node.demote_aborted')->exists())->toBeTrue();
});

test('the step-down is in the audit log before the final dump is taken, so it travels with it', function () {
    primaryReadyToStepDown();
    $recordedAtDump = null;

    app()->instance(DatabaseDumper::class, new class($recordedAtDump) extends DatabaseDumper
    {
        public function __construct(public ?bool &$seen) {}

        public function dump(string $path): void
        {
            $this->seen = AuditLog::where('action', 'node.demoted')->exists();
            File::ensureDirectoryExists(dirname($path));
            File::put($path, 'dump');
        }
    });
    fakeHelper(['zt-stop' => ['zerotier_active' => false], 'push' => ['pushed' => true, 'included_dump' => true], 'deactivate' => ['deactivated' => true]]);

    app(NodeManager::class)->demote();

    expect($recordedAtDump)->toBeTrue();
});

test('an administrator can step down without the final copy', function () {
    $node = primaryReadyToStepDown();
    fakeDumper();
    fakeHelper(['zt-stop' => ['zerotier_active' => false], 'push' => 'sending the copy to 10.0.0.2 failed', 'deactivate' => ['deactivated' => true]]);

    app(NodeManager::class)->demote(withoutFinalCopy: true);

    expect($node->refresh()->isStandby())->toBeTrue();
    expect(AuditLog::where('action', 'node.demoted')->first()->details['without_final_copy'])->toBeTrue();
});

test('a primary with no standby sign-in cannot step down', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    config(['database.connections.standby.database' => $node->directory().'-missing.sqlite']);
    fakeHelper(['zt-stop' => ['zerotier_active' => false]]);

    expect(fn () => app(NodeManager::class)->demote())->toThrow(NodeException::class, 'no standby sign-in');
    expect(ranHelper('zt-stop'))->toBeFalse();
});

// ─── Replication ─────────────────────────────────────────────────

test('the primary dumps the database only when a dump is due', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    $dumper = fakeDumper();
    fakeHelper(['push' => ['pushed' => true, 'included_dump' => true]]);
    $nodes = app(NodeManager::class);

    $nodes->replicate();
    $nodes->replicate();

    expect($dumper->calls)->toBe(['dump']);
    expect($node->refresh()->get('last_push.ok'))->toBeTrue();
    expect(File::exists($node->path('outbox/wiretier.sql.gz')))->toBeFalse();

    $this->travel(6)->minutes();
    $nodes->replicate();

    expect($dumper->calls)->toBe(['dump', 'dump']);
});

test('a failed copy is recorded and its dump kept for the next attempt', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    fakeDumper();
    fakeHelper(['push' => 'sending the copy to 10.0.0.2 failed']);

    app(NodeManager::class)->replicate();

    expect($node->refresh()->get('last_push'))->toMatchArray(['ok' => false, 'error' => 'Sending the copy to 10.0.0.2 failed.']);
    expect(File::exists($node->path('outbox/wiretier.sql.gz')))->toBeTrue();
});

test('nothing is sent from a standby or when no other node is configured', function () {
    $dumper = fakeDumper();

    useNode(['role' => 'standby']);
    fakeHelper([]);
    app(NodeManager::class)->replicate();

    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['status' => ['zerotier_active' => true, 'peer_host' => '', 'peer_port' => 22]]);
    app(NodeManager::class)->replicate();

    expect($dumper->calls)->toBe([]);
    expect(ranHelper('push'))->toBeFalse();
});

// ─── Watchdog ────────────────────────────────────────────────────

test('the watchdog starts ZeroTier on a primary where it is not running', function () {
    useNode(['role' => 'primary', 'generation' => 2]);
    fakeHelper(['peer-status' => peerReply('standby', generation: 2), 'zt-start' => ['zerotier_active' => true]]);

    app(NodeManager::class)->watch();

    expect(ranHelper('zt-start'))->toBeTrue();
});

test('the watchdog stops ZeroTier found running on a standby', function () {
    useNode(['role' => 'standby']);
    fakeHelper([
        'status' => ['zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 22],
        'peer-status' => peerReply('primary', zerotier: true),
        'zt-stop' => ['zerotier_active' => false],
    ]);

    app(NodeManager::class)->watch();

    expect(ranHelper('zt-stop'))->toBeTrue();
});

test('a primary steps down when the other node holds a later promotion', function () {
    $node = useNode(['role' => 'primary', 'generation' => 2, 'promoted_at' => now()->subDay()->timestamp]);
    fakeHelper([
        'status' => ['zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 22],
        'peer-status' => peerReply('primary', generation: 3, zerotier: true, promotedAt: now()->timestamp),
        'deactivate' => ['deactivated' => true],
    ]);

    app(NodeManager::class)->watch();

    expect(ranHelper('deactivate'))->toBeTrue();
    expect(ranHelper('push'))->toBeFalse();
    expect($node->refresh()->isStandby())->toBeTrue();
    expect($node->get('fenced.reason'))->toContain('generation 3');
    expect(AuditLog::where('action', 'node.fenced')->exists())->toBeTrue();
});

test('a primary keeps running when the other node holds an earlier promotion', function () {
    $node = useNode(['role' => 'primary', 'generation' => 3, 'promoted_at' => now()->timestamp]);
    fakeHelper([
        'status' => ['zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 22],
        'peer-status' => peerReply('primary', generation: 2, zerotier: true, promotedAt: now()->subDay()->timestamp),
        'deactivate' => ['deactivated' => true],
    ]);

    app(NodeManager::class)->watch();

    expect(ranHelper('deactivate'))->toBeFalse();
    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('the watchdog does nothing on a standalone node', function () {
    Process::fake();

    app(NodeManager::class)->watch();

    Process::assertNothingRan();
});

// ─── Pairing and setup ───────────────────────────────────────────

test('the pairing command carries this node\'s address and public keys and no secrets', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['pair-info' => ['host_key' => 'ssh-ed25519 AAAAHOSTKEY', 'sync_pubkey' => 'ssh-ed25519 AAAASYNCKEY']]);

    $command = app(NodeManager::class)->pairingCommand('10.0.0.1', 2222);
    $blob = base64_decode(last(explode(' ', $command)));

    expect($command)->toStartWith('sudo bash '.NodeHelper::appPath('bin/wiretier-node').' pair ');
    expect($blob)->toContain("HOST=10.0.0.1\n", "PORT=2222\n", "PUBKEY=ssh-ed25519 AAAASYNCKEY\n", "HOSTKEY=ssh-ed25519 AAAAHOSTKEY\n", 'KEYCHECK='.NodeManager::keyCheck());
    expect($blob)->not->toContain(config('app.key'));
});

test('a pairing command needs a plain address', function (string $host) {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['pair-info' => ['host_key' => 'k', 'sync_pubkey' => 'k']]);

    expect(fn () => app(NodeManager::class)->pairingCommand($host, 22))->toThrow(NodeException::class);
})->with(['10.0.0.1; rm -rf /', '$(id)', 'host name', '']);

test('setup records the role and creates the standby sign-in once', function () {
    $node = useNode();
    config(['database.connections.standby.database' => $node->directory().'-standby.sqlite']);

    $this->artisan('node:init', ['--role' => 'standby', '--key-check' => NodeManager::keyCheck()])
        ->expectsOutputToContain('Password:')
        ->assertSuccessful();

    expect($node->refresh()->isStandby())->toBeTrue();
    expect(User::on('standby')->where('email', 'operator@standby.local')->count())->toBe(1);

    // Running it again keeps the same account and shows no password.
    $this->artisan('node:init', ['--role' => 'standby'])->doesntExpectOutputToContain('Password:')->assertSuccessful();
    expect(User::on('standby')->count())->toBe(1);
});

test('setup refuses to change an existing node\'s role', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    config(['database.connections.standby.database' => $node->directory().'-standby.sqlite']);

    $this->artisan('node:init', ['--role' => 'standby'])->assertFailed();

    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('the setup pre-check refuses a role change and changes nothing', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    $database = $node->directory().'-standby.sqlite';
    config(['database.connections.standby.database' => $database]);

    $this->artisan('node:init', ['--role' => 'standby', '--check' => true])->assertFailed();
    $this->artisan('node:init', ['--role' => 'primary', '--check' => true])->assertSuccessful();

    expect($node->refresh()->isPrimary())->toBeTrue();
    expect(file_exists($database))->toBeFalse();
});

test('setup refuses a standby whose APP_KEY differs from the primary\'s', function () {
    $node = useNode();
    config(['database.connections.standby.database' => $node->directory().'-standby.sqlite']);

    $this->artisan('node:init', ['--role' => 'standby', '--key-check' => str_repeat('0', 64)])->assertFailed();

    expect($node->refresh()->isStandalone())->toBeTrue();
});

// ─── The helper wrapper and the database dump ────────────────────

test('only known helper commands can be run, each as a single fixed word', function () {
    fakeHelper([]);

    expect(fn () => app(NodeHelper::class)->run('status; id'))->toThrow(InvalidArgumentException::class);
    expect(fn () => app(NodeHelper::class)->run('install'))->toThrow(InvalidArgumentException::class);
    Process::assertNothingRan();

    app(NodeHelper::class)->run('status');

    Process::assertRan(fn ($process) => $process->command === ['sudo', '-n', base_path('bin/wiretier-node'), 'status']);
});

test('the database password never appears on the dump command line', function () {
    config(['database.connections.fake_mysql' => ['driver' => 'mysql', 'host' => '127.0.0.1', 'port' => 3306, 'database' => 'wiretier', 'username' => 'app', 'password' => 's3cret-"pw']]);
    $default = config('database.default');
    $path = $this->node->directory().'/outbox/wiretier.sql.gz';

    Process::fake(function ($process) {
        // Stand in for mysqldump: write the result file it was asked for.
        $target = collect($process->command)->first(fn ($part) => str_starts_with($part, '--result-file='));
        file_put_contents(substr($target, strlen('--result-file=')), "-- dump\n");

        return Process::result();
    });

    // Only while dumping: the test's own database must be the default again
    // before the test ends.
    config(['database.default' => 'fake_mysql']);
    try {
        app(DatabaseDumper::class)->dump($path);
    } finally {
        config(['database.default' => $default]);
    }

    Process::assertRan(function ($process) {
        $line = implode(' ', $process->command);

        return str_contains($line, '--single-transaction')
            && str_contains($line, '--ignore-table=wiretier.sessions')
            && ! str_contains($line, 's3cret')
            && last($process->command) === 'wiretier';
    });
    expect(gzdecode(File::get($path)))->toBe("-- dump\n");
});

test('failover copies are refused for a database that is not MySQL or MariaDB', function () {
    expect(fn () => app(DatabaseDumper::class)->dump($this->node->directory().'/x.gz'))
        ->toThrow(NodeException::class, 'MySQL or MariaDB');
});

// ─── The page's role changes ─────────────────────────────────────

test('promoting from the page needs the operator\'s password and signs them out', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby'), 'activate' => ['activated' => true]]);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);

    $page = Livewire::actingAs($operator)->test('pages::node')->call('confirmPromote');

    $page->set('password', 'wrong')->call('promote')->assertHasErrors(['password']);
    expect($node->refresh()->isStandby())->toBeTrue();

    $page->set('password', 'password')->call('promote')->assertRedirect(route('login', ['node' => 'promoted']));
    expect($node->refresh()->isPrimary())->toBeTrue();
    $this->assertGuest();
});

test('the page asks for confirmation when the other node cannot be reached', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => 'unreachable', 'activate' => ['activated' => true]]);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);

    $page = Livewire::actingAs($operator)->test('pages::node')
        ->call('confirmPromote')
        ->assertSet('peer_unreachable', true)
        ->assertSee('The other node cannot be reached');

    // Without the tick, the password alone is not enough.
    $page->set('password', 'password')->call('promote');
    expect($node->refresh()->isStandby())->toBeTrue();

    $page->set('confirm_peer_down', true)->set('password', 'password')->call('promote');
    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('the confirmation cannot be switched on from the browser when the other node is reachable', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);
    fakeHelper([]);

    Livewire::actingAs($operator)->test('pages::node')->set('peer_unreachable', true);
})->throws(Exception::class);

// ─── Setup guide and commands shown on the page ──────────────────

function systemAdmin(): User
{
    test()->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);

    return User::where('email', 'superadmin@security-test.local')->first();
}

test('a single node is shown the install command for the address typed in', function () {
    config(['wiretier.node.helper' => '/nonexistent/wiretier-node']);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertSee('Make this machine the primary')
        ->assertSee('Enter the address to get the command.')
        ->assertDontSee('install --peer')
        ->set('peer_address', '10.0.0.2')
        ->assertSee('sudo bash '.base_path('bin/wiretier-node').' install --peer 10.0.0.2');
});

test('an address that is not a plain host never becomes part of a command', function (string $address) {
    config(['wiretier.node.helper' => '/nonexistent/wiretier-node']);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->set('peer_address', $address)
        ->assertSee('Enter a plain IP address or host name.')
        ->assertDontSee('install --peer');
})->with(['10.0.0.2; rm -rf /', '$(curl evil.example)', '10.0.0.2 --web-user root', '`id`']);

test('a primary still being set up is guided through pairing the second machine', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['pair-info' => ['host_key' => 'ssh-ed25519 AAAAHOSTKEY', 'sync_pubkey' => 'ssh-ed25519 AAAASYNCKEY']]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertSee('Set up a standby node')
        ->assertSee('Make the second machine the standby')
        ->set('this_host', '10.0.0.1')
        ->call('generatePairingCommand')
        ->assertSee('sudo bash '.base_path('bin/wiretier-node').' pair ')
        ->assertSee('Check other node');
});

test('a primary with no second machine recorded is shown the set-peer command', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['status' => ['zerotier_active' => true, 'peer_host' => '', 'peer_port' => 22]]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->set('peer_address', 'standby.example.com')
        ->assertSee('sudo wiretier-node set-peer standby.example.com');
});

test('a failed connection check shows the reason and the command to test SSH by hand', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper([
        'status' => ['zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 2222],
        'peer-status' => 'the other node (10.0.0.2) could not be reached over SSH',
    ]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->call('checkPeer')
        ->assertSee('The other node (10.0.0.2) could not be reached over SSH.')
        ->assertSee('-p 2222 wiretier-sync@10.0.0.2 status');
});

test('once set up, the guide gives way to status and the commands stay available', function () {
    useNode([
        'role' => 'primary', 'generation' => 1, 'last_push_ok_at' => now()->timestamp,
        'peer' => ['reachable' => true, 'role' => 'standby', 'generation' => 0, 'zerotier_active' => false, 'checked_at' => now()->timestamp, 'error' => null],
    ]);
    fakeHelper(['status' => ['zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 22]]);
    $webUser = posix_getpwuid(posix_geteuid())['name'];

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertDontSee('Set up a standby node')
        ->assertSee('Commands for this machine')
        ->assertSee('sudo -u '.$webUser.' php '.base_path('artisan').' node:replicate --dump')
        ->assertSee('sudo wiretier-node status')
        ->assertSee('wiretier-sync@10.0.0.2 status')
        ->set('peer_address', '10.0.0.9')
        ->assertSee('sudo wiretier-node set-peer 10.0.0.9');
});

test('a standby is shown its own commands and no setup guide', function () {
    useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    fakeHelper([]);

    Livewire::actingAs(User::factory()->create(['email' => 'operator@standby.local']))->test('pages::node')
        ->assertDontSee('Set up a standby node')
        ->assertSee('node:init --reset-operator')
        ->assertDontSee('node:replicate --dump');
});

// ─── One operation at a time ─────────────────────────────────────

/** Hold the node's operation lock, as a role change or copy in another process would. */
function holdOperationLock(NodeState $node)
{
    File::ensureDirectoryExists($node->directory());
    $handle = fopen($node->path('operation.lock'), 'c');
    flock($handle, LOCK_EX);

    return $handle;
}

test('the scheduled copy and watchdog stand aside while a role change is running', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    $dumper = fakeDumper();
    fakeHelper(['push' => ['pushed' => true, 'included_dump' => true], 'zt-start' => ['zerotier_active' => true]]);
    $lock = holdOperationLock($node);

    expect(app(NodeManager::class)->replicate())->toStartWith('Skipped:');
    expect(app(NodeManager::class)->watch())->toStartWith('Skipped:');
    expect($dumper->calls)->toBe([]);
    expect(helperCalls())->toBe([]);

    fclose($lock);

    expect(app(NodeManager::class)->replicate())->toBe('Copy sent to the other node.');
});

test('a role change is refused while another operation holds the node', function () {
    config(['wiretier.node.lock_wait' => 0]);
    $node = primaryReadyToStepDown();
    fakeDumper();
    fakeHelper(['zt-stop' => ['zerotier_active' => false]]);
    $lock = holdOperationLock($node);

    expect(fn () => app(NodeManager::class)->demote())->toThrow(NodeException::class, 'Another failover operation is running');
    expect(ranHelper('zt-stop'))->toBeFalse();
    expect($node->refresh()->isPrimary())->toBeTrue();

    fclose($lock);
});

test('two writers of the node state do not undo each other', function () {
    $first = useNode(['role' => 'primary', 'generation' => 3]);
    $second = new NodeState($first->directory());

    // The first has read the state; then the second changes the role.
    expect($first->isPrimary())->toBeTrue();
    $second->put(['role' => 'standby', 'demoted_at' => 123]);

    // The first now records something unrelated, from its older view.
    $first->put(['peer' => ['reachable' => true]]);

    $fresh = new NodeState($first->directory());
    expect($fresh->isStandby())->toBeTrue();
    expect($fresh->get('demoted_at'))->toBe(123);
    expect($fresh->get('peer.reachable'))->toBeTrue();
});

test('an unexpected error during the final copy never leaves ZeroTier stopped on the primary', function () {
    $node = primaryReadyToStepDown();
    app()->instance(DatabaseDumper::class, new class extends DatabaseDumper
    {
        public function dump(string $path): void
        {
            throw new TypeError('something broke that nobody planned for');
        }
    });
    fakeHelper(['zt-stop' => ['zerotier_active' => false], 'zt-start' => ['zerotier_active' => true], 'deactivate' => ['deactivated' => true]]);

    // Even when asked to step down without the final copy: this was not a delivery failure.
    expect(fn () => app(NodeManager::class)->demote(withoutFinalCopy: true))->toThrow(FinalCopyFailedException::class, 'unexpected error');

    expect(helperCalls())->toContain('zt-stop', 'zt-start');
    expect(ranHelper('deactivate'))->toBeFalse();
    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('a dump leaves no temporary files behind, whether it works or fails', function () {
    config(['database.connections.fake_mysql' => ['driver' => 'mysql', 'host' => '127.0.0.1', 'port' => 3306, 'database' => 'wiretier', 'username' => 'app', 'password' => 'x']]);
    $default = config('database.default');
    $path = $this->node->directory().'/outbox/wiretier.sql.gz';

    // mysqldump "succeeds" without writing anything.
    Process::fake(fn () => Process::result());

    config(['database.default' => 'fake_mysql']);
    try {
        expect(fn () => app(DatabaseDumper::class)->dump($path))->toThrow(NodeException::class, 'produced no output');
    } finally {
        config(['database.default' => $default]);
    }

    expect(File::files(dirname($path)))->toBe([]);
});

// ─── Release-based deploys (Laravel Forge zero downtime and similar) ─────

/** Run $callback as if the app were deployed in $site/releases/$release. */
function asRelease(string $release, bool $currentLink, Closure $callback): void
{
    $site = sys_get_temp_dir().'/wiretier-site-'.bin2hex(random_bytes(6));
    $base = base_path();

    mkdir($site.'/releases/'.$release, 0700, true);
    touch($site.'/releases/'.$release.'/artisan');

    if ($currentLink) {
        symlink($site.'/releases/'.$release, $site.'/current');
    }

    try {
        app()->setBasePath($site.'/releases/'.$release);
        $callback($site);
    } finally {
        app()->setBasePath($base);
        @unlink($site.'/current');
        @unlink($site.'/releases/'.$release.'/artisan');
        @rmdir($site.'/releases/'.$release);
        @rmdir($site.'/releases');
        @rmdir($site);
    }
}

test('commands point at the "current" link when the app runs from a release folder', function () {
    asRelease('86671238', true, function (string $site) {
        expect(NodeHelper::appPath())->toBe($site.'/current');
        expect(NodeHelper::appPath('bin/wiretier-node'))->toBe($site.'/current/bin/wiretier-node');
        expect(NodeHelper::appPath('artisan'))->not->toContain('releases');
    });
});

test('commands use the app folder itself when there is no "current" link', function () {
    asRelease('86671238', false, function (string $site) {
        expect(NodeHelper::appPath('artisan'))->toBe($site.'/releases/86671238/artisan');
    });

    expect(NodeHelper::appPath('artisan'))->toBe(base_path('artisan'));
});

test('the pairing command for the other machine goes through "current", not a release folder', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['pair-info' => ['host_key' => 'ssh-ed25519 AAAAHOSTKEY', 'sync_pubkey' => 'ssh-ed25519 AAAASYNCKEY']]);

    asRelease('86671238', true, function (string $site) {
        expect(app(NodeManager::class)->pairingCommand('10.0.0.1', 22))
            ->toStartWith('sudo bash '.$site.'/current/bin/wiretier-node pair ');
    });
});

test('the standby sign-in database is kept under storage, which survives a deploy', function () {
    $defaults = require base_path('config/database.php');

    expect($defaults['connections']['standby']['database'])->toBe(storage_path('app/node/standby.sqlite'));
    expect((require base_path('config/wiretier.php'))['node']['standby_database'])->toBe(storage_path('app/node/standby.sqlite'));
});

test('the app and the root helper agree on the helper version', function () {
    preg_match('/^readonly VERSION=(\d+)$/m', file_get_contents(base_path('bin/wiretier-node')), $match);

    expect((int) ($match[1] ?? 0))->toBe(NodeHelper::VERSION);
});

test('an out of date root helper is flagged with the command that refreshes it', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['status' => ['helper_version' => NodeHelper::VERSION - 1, 'zerotier_active' => true, 'zerotier_enabled' => false, 'peer_host' => '10.0.0.2', 'peer_port' => 22, 'snapshot_at' => null]]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertSee('The root helper on this machine is out of date')
        ->assertSee('sudo bash '.NodeHelper::appPath('bin/wiretier-node').' update');
});

test('an up to date root helper is not flagged', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper([]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertDontSee('The root helper on this machine is out of date');
});

// ─── ZeroTier versions on the two nodes ──────────────────────────────

/** A primary whose own ZeroTier is $mine, paired with a standby running $theirs. */
function nodesRunning(mixed $mine, mixed $theirs, string $role = 'primary'): NodeState
{
    $node = useNode(['role' => $role, 'name' => 'syd01', 'generation' => 1, 'promoted_at' => now()->timestamp]);

    fakeHelper([
        'status' => ['helper_version' => NodeHelper::VERSION, 'zerotier_active' => $role === 'primary', 'zerotier_enabled' => false, 'zerotier_version' => $mine, 'peer_host' => '10.0.0.2', 'peer_port' => 22, 'snapshot_at' => null],
        'peer-status' => peerReply($role === 'primary' ? 'standby' : 'primary', zerotier: $role !== 'primary', version: $theirs),
    ]);

    return $node;
}

test('the primary emails every system admin when the nodes run different ZeroTier versions', function () {
    Mail::fake();
    $admin = systemAdmin();
    $node = nodesRunning('1.16.2', '1.14.0');

    app(NodeManager::class)->watch();

    Mail::assertQueued(ZerotierVersionMismatch::class, fn ($mail) => $mail->hasTo($admin->email)
        && $mail->thisNode === 'syd01' && $mail->thisVersion === '1.16.2'
        && $mail->otherNode === 'other' && $mail->otherVersion === '1.14.0');
    expect($node->refresh()->get('version_alert'))->toBe('1.16.2|1.14.0');
    expect($node->get('peer.zerotier_version'))->toBe('1.14.0');
});

test('a version mismatch is emailed once, not every minute', function () {
    Mail::fake();
    systemAdmin();
    nodesRunning('1.16.2', '1.14.0');

    app(NodeManager::class)->watch();
    $sent = Mail::queued(ZerotierVersionMismatch::class)->count();
    app(NodeManager::class)->watch();
    app(NodeManager::class)->watch();

    expect($sent)->toBeGreaterThan(0);
    expect(Mail::queued(ZerotierVersionMismatch::class))->toHaveCount($sent);
});

test('matching versions clear the alert, so a later mismatch is emailed again', function () {
    Mail::fake();
    systemAdmin();
    $node = nodesRunning('1.16.2', '1.16.2');
    $node->put(['version_alert' => '1.16.2|1.14.0']);

    app(NodeManager::class)->watch();

    Mail::assertNothingQueued();
    expect($node->refresh()->get('version_alert'))->toBeNull();
});

test('matching versions send nothing', function () {
    Mail::fake();
    systemAdmin();
    $node = nodesRunning('1.16.2', '1.16.2');

    app(NodeManager::class)->watch();

    Mail::assertNothingQueued();
    expect($node->refresh()->get('version_alert'))->toBeNull();
});

test('a version that cannot be read is not treated as a mismatch', function (mixed $mine, mixed $theirs) {
    Mail::fake();
    systemAdmin();
    $node = nodesRunning($mine, $theirs);

    app(NodeManager::class)->watch();

    Mail::assertNothingQueued();
    expect($node->refresh()->get('version_alert'))->toBeNull();
})->with([
    'other node has an older helper' => ['1.16.2', null],
    'this node cannot read it' => ['', '1.16.2'],
    'not a version' => ['1.16.2', '1.16.2; rm -rf /'],
]);

test('the standby does not send the version email', function () {
    Mail::fake();
    systemAdmin();
    nodesRunning('1.14.0', '1.16.2', role: 'standby');

    app(NodeManager::class)->watch();

    Mail::assertNothingQueued();
});

test('a mail failure never stops the role check', function () {
    systemAdmin();
    nodesRunning('1.16.2', '1.14.0');
    Mail::shouldReceive('to')->andThrow(new RuntimeException('mail is down'));

    expect(app(NodeManager::class)->watch())->toBe('Primary; ZeroTier is running.');
});

test('the page shows both ZeroTier versions and warns when they differ', function () {
    Mail::fake();
    $admin = systemAdmin();
    nodesRunning('1.16.2', '1.14.0');
    app(NodeManager::class)->checkPeer();

    Livewire::actingAs($admin)->test('pages::node')
        ->assertSee('The two nodes run different ZeroTier versions')
        ->assertSee('This node has 1.16.2 and the other node has 1.14.0');
});

test('the page shows no version warning when the nodes match', function () {
    $admin = systemAdmin();
    nodesRunning('1.16.2', '1.16.2');
    app(NodeManager::class)->checkPeer();

    Livewire::actingAs($admin)->test('pages::node')
        ->assertSee('ZeroTier version')
        ->assertSee('1.16.2')
        ->assertDontSee('The two nodes run different ZeroTier versions');
});

test('the version email names both nodes and versions, with node names as inert text', function () {
    $mail = new ZerotierVersionMismatch('syd01', '1.16.2', '[click](https://evil.example)', '1.14.0');

    $mail->assertSeeInHtml('1.16.2');
    $mail->assertSeeInHtml('1.14.0');
    $mail->assertSeeInHtml('syd01');
    $mail->assertDontSeeInHtml('href="https://evil.example"', false);
    $mail->assertHasSubject('ZeroTier versions differ between the '.config('app.name').' nodes');
});

test('a refused promotion leaves its reason in the log', function () {
    Log::spy();
    $node = useNode(['role' => 'standby', 'generation' => 0]);
    receiveSnapshot($node);
    fakeHelper(['peer-status' => peerReply('primary', zerotier: true)]);

    expect(fn () => app(NodeManager::class)->promote())->toThrow(NodeException::class);

    Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'Promotion to primary did not go ahead: The other node is still running as primary'));
});

// ─── Refusals are always visible ─────────────────────────────────────

test('a refused promotion says why inside the dialog, and the node stays on standby', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('primary', zerotier: true)]);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);

    Livewire::actingAs($operator)->test('pages::node')
        ->call('confirmPromote')
        ->set('password', 'password')
        ->call('promote')
        ->assertNoRedirect()
        ->assertSee('This node was not promoted')
        ->assertSee('The other node is still running as primary. Switch it to standby first, then promote this one.')
        ->call('confirmPromote')
        ->assertDontSee('This node was not promoted');

    expect($node->refresh()->isStandby())->toBeTrue();
});

test('a failed step of promotion says why inside the dialog', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby'), 'activate' => 'could not start ZeroTier']);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);

    Livewire::actingAs($operator)->test('pages::node')
        ->call('confirmPromote')
        ->set('password', 'password')
        ->call('promote')
        ->assertSee('This node was not promoted')
        ->assertSee('Could not start ZeroTier.');

    expect($node->refresh()->isStandby())->toBeTrue();
});

test('a refused step-down says why inside the dialog', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    fakeHelper(['status' => ['helper_version' => NodeHelper::VERSION, 'zerotier_active' => true, 'zerotier_enabled' => false, 'peer_host' => '', 'peer_port' => 22, 'snapshot_at' => null]]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->call('confirmDemote')
        ->set('password', 'password')
        ->call('demote')
        ->assertNoRedirect()
        ->assertSee('This node was not switched to standby');

    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('the app layouts can show notices', function (string $url) {
    $this->actingAs(systemAdmin())->get($url)->assertOk()->assertSee('<ui-toast', false);
})->with(['/node', '/zerotier/networks', '/settings/profile']);

// ─── The configuration cache (every deploy runs "config:cache") ──────

/**
 * Boot the node provider the way a new request would after "config:cache"
 * ran while the settings in $cached were in force.
 */
function bootFromConfigCache(array $cached, string $role, Closure $callback): void
{
    $live = app('config');

    try {
        app()->instance('config', new ConfigRepository($cached));
        useNode(['role' => $role, 'generation' => 1]);
        (new NodeServiceProvider(app()))->register();

        $callback();
    } finally {
        File::deleteDirectory(config('wiretier.node.state_path'));
        app()->instance('config', $live);
    }
}

/** What "config:cache" writes when it runs on a standby whose main settings are MySQL and Redis. */
function configCachedOnStandby(): array
{
    $live = app('config');

    try {
        app()->instance('config', new ConfigRepository(array_replace_recursive($live->all(), [
            'database' => ['default' => 'mysql'],
            'session' => ['driver' => 'redis'],
            'cache' => ['default' => 'redis'],
            'queue' => ['default' => 'redis'],
        ])));

        NodeServiceProvider::useStandbyConfig();

        return config()->all();
    } finally {
        app()->instance('config', $live);
    }
}

test('a config cache built on a standby still records the main database', function () {
    $cached = configCachedOnStandby();

    expect($cached['database']['default'])->toBe('standby');
    expect($cached['wiretier']['node']['primary'])->toBe([
        'database.default' => 'mysql',
        'session.driver' => 'redis',
        'cache.default' => 'redis',
        'queue.default' => 'redis',
    ]);
});

test('a standby booted from a cache built on standby knows its main database, so it can be promoted', function () {
    bootFromConfigCache(configCachedOnStandby(), 'standby', function () {
        expect(config('database.default'))->toBe('standby');
        expect(NodeServiceProvider::primaryConnection())->toBe('mysql');

        NodeServiceProvider::usePrimaryConfig();

        expect(config('database.default'))->toBe('mysql');
        expect(config('session.driver'))->toBe('redis');
        expect(config('cache.default'))->toBe('redis');
        expect(config('queue.default'))->toBe('redis');
    });
});

test('a primary booted from a cache built on standby uses its main settings, not the cached standby ones', function () {
    bootFromConfigCache(configCachedOnStandby(), 'primary', function () {
        expect(config('database.default'))->toBe('mysql');
        expect(config('session.driver'))->toBe('redis');
        expect(config('cache.default'))->toBe('redis');
        expect(config('queue.default'))->toBe('redis');
        expect(NodeServiceProvider::primaryConnection())->toBe('mysql');
    });
});

test('a standby booted from a cache built on the primary runs on its own disk', function () {
    $cached = array_replace_recursive(config()->all(), ['database' => ['default' => 'mysql'], 'session' => ['driver' => 'redis']]);

    bootFromConfigCache($cached, 'standby', function () {
        expect(config('database.default'))->toBe('standby');
        expect(config('session.driver'))->toBe('file');
        expect(NodeServiceProvider::primaryConnection())->toBe('mysql');
    });
});

// ─── Straight after a promotion ──────────────────────────────────────

test('a node just promoted shows neither the setup guide nor a stale copy warning', function () {
    $peer = ['reachable' => true, 'role' => 'standby', 'generation' => 1, 'zerotier_active' => false, 'checked_at' => now()->timestamp, 'error' => null];
    $node = useNode(['role' => 'primary', 'generation' => 2, 'promoted_at' => now()->timestamp, 'last_push_ok_at' => null, 'peer' => $peer]);
    fakeHelper([]);
    $admin = systemAdmin();

    Livewire::actingAs($admin)->test('pages::node')
        ->assertDontSee('Set up a standby node')
        ->assertDontSee('No copy has been delivered');

    // Still nothing delivered well after the promotion: that is a fault.
    $node->put(['promoted_at' => now()->subHour()->timestamp]);

    Livewire::actingAs($admin)->test('pages::node')
        ->assertDontSee('Set up a standby node')
        ->assertSee('No copy has been delivered');
});

// ─── The scheduler heartbeat ─────────────────────────────────────────

/** A primary's record of a reachable standby, whose scheduler last ran at $schedulerAt. */
function standbyLastSeen(?int $schedulerAt, ?int $checkedAt = null): array
{
    return ['reachable' => true, 'role' => 'standby', 'generation' => 0, 'zerotier_active' => false, 'scheduler_at' => $schedulerAt, 'checked_at' => $checkedAt ?? now()->timestamp, 'error' => null];
}

test('the scheduler records a heartbeat on both roles and nothing on a standalone node', function (?string $role) {
    $node = useNode($role ? ['role' => $role, 'generation' => 1] : []);
    $event = collect(app(Schedule::class)->events())->first(fn ($event) => $event->description === 'node:heartbeat');

    expect($event)->not->toBeNull();
    expect($event->expression)->toBe('* * * * *');
    expect($event->filtersPass(app()))->toBe($role !== null);

    if ($role) {
        $event->run(app());

        expect($node->refresh()->schedulerRunning())->toBeTrue();
        expect(json_decode(File::get($node->path('status.json')), true)['scheduler_at'])->toBe($node->get('scheduler_at'));
    }
})->with(['primary', 'standby', 'standalone' => null]);

test('a role check run by hand does not count as the scheduler running', function () {
    $node = useNode(['role' => 'standby', 'generation' => 0]);
    fakeHelper(['peer-status' => peerReply('primary', zerotier: true)]);

    $this->artisan('node:watch')->assertSuccessful();

    expect($node->refresh()->schedulerRunning())->toBeFalse();
});

test('checking the other node picks up its heartbeat', function (mixed $reported, ?int $expected) {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    $reply = peerReply('standby');
    $reply['node']['scheduler_at'] = $reported;
    fakeHelper(['peer-status' => $reply]);

    app(NodeManager::class)->checkPeer();

    expect($node->refresh()->get('peer.scheduler_at'))->toBe($expected);
})->with([[1798111300, 1798111300], [null, null], ['soon', null]]);

test('the primary\'s page warns when the standby\'s scheduler has stopped or never ran', function (?int $secondsAgo) {
    useNode([
        'role' => 'primary', 'generation' => 1, 'last_push_ok_at' => now()->timestamp, 'scheduler_at' => now()->timestamp,
        'peer' => standbyLastSeen($secondsAgo === null ? null : now()->timestamp - $secondsAgo),
    ]);
    fakeHelper([]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertSee('The scheduler is not running on the standby')
        ->assertDontSee('The scheduler is not running on this node');
})->with(['stopped' => 301, 'never ran' => null]);

test('the primary does not blame the standby for its own stopped scheduler', function () {
    // This node last checked the standby an hour ago, and it was fine then.
    $hourAgo = now()->subHour()->timestamp;
    useNode([
        'role' => 'primary', 'generation' => 1, 'last_push_ok_at' => $hourAgo, 'scheduler_at' => $hourAgo,
        'peer' => standbyLastSeen($hourAgo - 30, checkedAt: $hourAgo),
    ]);
    fakeHelper([]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertSee('The scheduler is not running on this node')
        ->assertSee('schedule:run')
        ->assertDontSee('The scheduler is not running on the standby');
});

test('no scheduler warning is shown when both are running, or before failover is set up', function (array $state) {
    useNode($state === [] ? [] : $state + ['scheduler_at' => now()->timestamp, 'peer' => standbyLastSeen(now()->timestamp - 60)]);
    fakeHelper([]);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->assertDontSee('The scheduler is not running');
})->with([
    'both running' => [['role' => 'primary', 'generation' => 1]],
    'standalone' => [[]],
]);

test('the promote dialog warns about a missing scheduler but still allows the promotion', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby'), 'activate' => ['activated' => true]]);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);

    Livewire::actingAs($operator)->test('pages::node')
        ->call('confirmPromote')
        ->assertSee('This node has no scheduler running')
        ->set('password', 'password')
        ->call('promote')
        ->assertRedirect(route('login', ['node' => 'promoted']));

    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('the promote dialog has no scheduler warning when it is running', function () {
    useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local', 'scheduler_at' => now()->timestamp]);
    fakeHelper(['peer-status' => peerReply('standby')]);

    Livewire::actingAs(User::factory()->create(['email' => 'operator@standby.local']))->test('pages::node')
        ->call('confirmPromote')
        ->assertDontSee('This node has no scheduler running');
});

// ─── Switching over from the primary ─────────────────────────────────

/**
 * A stand-in for both machines. It follows ZeroTier on each side and fails
 * the test at once if both ever run together.
 */
class FakePair
{
    public bool $here = true;

    public bool $there = false;

    public string $peerRole = 'standby';

    public bool $reachable = true;

    /** What the other node does when asked to promote itself. */
    public ?Closure $onPromote = null;

    public array $peerOverrides = [];

    public array $localOverrides = [];

    public array $replies = [];

    public function set(string $side, bool $running): void
    {
        $this->{$side} = $running;

        expect($this->here && $this->there)->toBeFalse('ZeroTier ran on both nodes at once');
    }

    public function takeOver(): array
    {
        $this->set('there', true);
        $this->peerRole = 'primary';

        return ['promoted' => true];
    }

    public function install(): void
    {
        fakeHelper($this->replies + [
            'status' => fn () => $this->localOverrides + ['helper_version' => NodeHelper::VERSION, 'zerotier_active' => $this->here, 'zerotier_enabled' => false, 'zerotier_version' => '1.16.2', 'peer_host' => '10.0.0.2', 'peer_port' => 22, 'snapshot_at' => null],
            'peer-status' => function () {
                if (! $this->reachable) {
                    return 'the other node (10.0.0.2) could not be reached over SSH';
                }

                $reply = peerReply($this->peerRole, zerotier: $this->there);
                $reply['node']['scheduler_at'] = now()->timestamp;

                return array_replace_recursive($reply + ['helper_version' => NodeHelper::VERSION], $this->peerOverrides);
            },
            'zt-stop' => function () {
                $this->set('here', false);

                return ['zerotier_active' => false];
            },
            'zt-start' => function () {
                $this->set('here', true);

                return ['zerotier_active' => true];
            },
            'push' => ['pushed' => true, 'included_dump' => true],
            'deactivate' => ['deactivated' => true],
            'peer-promote' => fn () => ($this->onPromote ?? $this->takeOver(...))(),
        ]);
    }
}

function pairReadyToSwitch(?Closure $configure = null): array
{
    Sleep::fake();
    $node = primaryReadyToStepDown();
    $pair = new FakePair;
    $configure && $configure($pair);
    $pair->install();

    return [$node, $pair, fakeDumper()];
}

test('a switchover steps this node down with a final copy, then promotes the other one', function () {
    [$node, $pair, $dumper] = pairReadyToSwitch();

    $result = app(NodeManager::class)->switchOver();

    expect($result['status'])->toBe(NodeManager::SWITCH_DONE);
    expect($node->refresh()->isStandby())->toBeTrue();
    expect($pair->there)->toBeTrue();
    expect($pair->here)->toBeFalse();
    expect($dumper->calls)->toBe(['dump']);
    expect(array_values(array_intersect(helperCalls(), ['zt-stop', 'push', 'deactivate', 'peer-promote', 'zt-start'])))
        ->toBe(['zt-stop', 'push', 'deactivate', 'peer-promote']);
});

test('a switchover changes nothing when the other node is not ready', function (Closure $configure, string $reason) {
    [$node, $pair] = pairReadyToSwitch($configure);

    $result = app(NodeManager::class)->switchOver();

    expect($result['status'])->toBe(NodeManager::SWITCH_FAILED);
    expect($result['message'])->toContain($reason, 'Nothing was changed.');
    expect($node->refresh()->isPrimary())->toBeTrue();
    expect($pair->here)->toBeTrue();
    expect(ranHelper('zt-stop'))->toBeFalse();
    expect(ranHelper('peer-promote'))->toBeFalse();
})->with([
    'unreachable' => [fn (FakePair $pair) => $pair->reachable = false, 'cannot be reached'],
    'not a standby' => [fn (FakePair $pair) => $pair->peerRole = 'primary', 'not set up as a standby'],
    'no scheduler' => [fn (FakePair $pair) => $pair->peerOverrides = ['node' => ['scheduler_at' => 1]], 'scheduler is not running'],
    'different ZeroTier' => [fn (FakePair $pair) => $pair->peerOverrides = ['zerotier_version' => '1.14.0'], 'different ZeroTier versions'],
    'old helper there' => [fn (FakePair $pair) => $pair->peerOverrides = ['helper_version' => NodeHelper::VERSION - 1], 'helper on the other node is out of date'],
    'old helper here' => [fn (FakePair $pair) => $pair->localOverrides = ['helper_version' => NodeHelper::VERSION - 1], 'helper on this node is out of date'],
]);

test('this node takes the role back when the other one says it could not', function () {
    [$node, $pair] = pairReadyToSwitch(fn (FakePair $pair) => $pair->onPromote = fn () => ['promoted' => false, 'reason' => 'Importing the database dump failed.']);

    $result = app(NodeManager::class)->switchOver();

    expect($result['status'])->toBe(NodeManager::SWITCH_FAILED);
    expect($result['message'])->toContain('this node is the primary again', 'Importing the database dump failed.');
    expect($node->refresh()->isPrimary())->toBeTrue();
    expect($node->generation())->toBe(2);
    expect($pair->here)->toBeTrue();
    expect(AuditLog::where('action', 'node.switch_failed')->count())->toBe(1);
});

test('this node does not take the role back while ZeroTier runs on the other one', function () {
    [$node, $pair] = pairReadyToSwitch(fn (FakePair $pair) => $pair->onPromote = function () use ($pair) {
        $pair->set('there', true);

        return ['promoted' => false, 'reason' => 'An unexpected error occurred.'];
    });

    $result = app(NodeManager::class)->switchOver();

    expect($result['status'])->toBe(NodeManager::SWITCH_UNRESOLVED);
    expect($node->refresh()->isStandby())->toBeTrue();
    expect($pair->here)->toBeFalse();
});

test('no answer is never taken as a no: this node stays stopped', function () {
    [$node, $pair] = pairReadyToSwitch(fn (FakePair $pair) => $pair->onPromote = function () use ($pair) {
        $pair->reachable = false;

        return 'the other node (10.0.0.2) did not confirm that it took over';
    });

    $result = app(NodeManager::class)->switchOver();

    expect($result['status'])->toBe(NodeManager::SWITCH_UNRESOLVED);
    expect($node->refresh()->isStandby())->toBeTrue();
    expect($pair->here)->toBeFalse();
    expect(ranHelper('zt-start'))->toBeFalse();
});

test('a lost answer is settled by seeing the other node running as primary', function () {
    [$node, $pair] = pairReadyToSwitch(fn (FakePair $pair) => $pair->onPromote = function () use ($pair) {
        $pair->takeOver();

        return 'the other node (10.0.0.2) did not confirm that it took over';
    });

    expect(app(NodeManager::class)->switchOver()['status'])->toBe(NodeManager::SWITCH_DONE);
    expect($node->refresh()->isStandby())->toBeTrue();
});

test('a failed final copy leaves this node running as the primary', function () {
    [$node, $pair] = pairReadyToSwitch(fn (FakePair $pair) => $pair->replies = ['push' => 'sending the copy failed']);

    $result = app(NodeManager::class)->switchOver();

    expect($result['status'])->toBe(NodeManager::SWITCH_FAILED);
    expect($node->refresh()->isPrimary())->toBeTrue();
    expect($pair->here)->toBeTrue();
    expect(ranHelper('peer-promote'))->toBeFalse();
});

test('a step-down that fails late starts ZeroTier again', function () {
    [$node, $pair] = pairReadyToSwitch(fn (FakePair $pair) => $pair->replies = ['deactivate' => 'ZeroTier is still running']);

    expect(app(NodeManager::class)->switchOver()['status'])->toBe(NodeManager::SWITCH_FAILED);
    expect($node->refresh()->isPrimary())->toBeTrue();
    expect($pair->here)->toBeTrue();
});

test('a switchover withdrawn before it began does nothing', function () {
    [$node, $pair] = pairReadyToSwitch();
    app()->instance(SwitchOverLauncher::class, new class extends SwitchOverLauncher
    {
        public function start(): void {}
    });
    $nodes = app(NodeManager::class);

    $nodes->requestSwitchOver('admin@example.com');
    $result = $nodes->awaitSwitchOver(3);

    expect($result['status'])->toBe(NodeManager::SWITCH_FAILED);
    expect($result['message'])->toContain('did not start in time');

    // The process turns up late.
    $nodes->switchOver(fromPage: true);

    expect($node->refresh()->isPrimary())->toBeTrue();
    expect(ranHelper('zt-stop'))->toBeFalse();
});

test('a standby cannot hand over', function () {
    $node = useNode(['role' => 'standby']);

    expect(app(NodeManager::class)->switchOver()['status'])->toBe(NodeManager::SWITCH_FAILED);
    expect(fn () => app(NodeManager::class)->requestSwitchOver('x@example.com'))->toThrow(NodeException::class);
    expect(helperCalls())->toBe([]);
});

test('the switchover is launched as a process of its own, detached from the request', function () {
    Process::fake(['*' => Process::result()]);

    app(SwitchOverLauncher::class)->start();

    Process::assertRan(fn ($process) => array_slice($process->command, 0, 2) === ['setsid', '--fork']
        && array_slice($process->command, 3) === [base_path('artisan'), 'node:switch-over', '--from-page']
        && $process->quietly);
});

test('a launch that fails is reported and leaves nothing pending', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);
    Process::fake(['*' => Process::result(exitCode: 127)]);

    expect(fn () => app(NodeManager::class)->requestSwitchOver('x@example.com'))->toThrow(NodeException::class, 'could not be started');
    expect($node->refresh()->get('switch'))->toBeNull();
});

test('the other node promotes itself on request and answers in JSON', function () {
    $node = useNode(['role' => 'standby']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('standby'), 'activate' => ['activated' => true]]);

    $this->artisan('node:promote --requested-by-peer')->expectsOutput('{"promoted":true}')->assertSuccessful();

    expect($node->refresh()->isPrimary())->toBeTrue();
});

test('the other node refuses to promote itself while this one still runs', function () {
    $node = useNode(['role' => 'standby']);
    receiveSnapshot($node);
    fakeDumper();
    fakeHelper(['peer-status' => peerReply('primary', zerotier: true)]);

    $this->artisan('node:promote --requested-by-peer')->expectsOutputToContain('{"promoted":false,"reason":"The other node is still running')->assertFailed();

    expect($node->refresh()->isStandby())->toBeTrue();
    expect(ranHelper('activate'))->toBeFalse();
});

test('a node asked to take over checks again after the import, before it starts ZeroTier', function (array|string $second) {
    $node = useNode(['role' => 'standby']);
    receiveSnapshot($node);
    fakeDumper();
    $checks = 0;
    fakeHelper(['peer-status' => function () use (&$checks, $second) {
        return ++$checks === 1 ? peerReply('standby') : $second;
    }]);

    $this->artisan('node:promote --requested-by-peer')->assertFailed();

    expect($node->refresh()->isStandby())->toBeTrue();
    expect(ranHelper('activate'))->toBeFalse();
})->with([
    'back in service' => [fn () => peerReply('primary', zerotier: true)],
    'out of contact' => [fn () => 'could not be reached'],
]);

test('switching over from the page needs the password, then signs out to the outcome', function () {
    [$node] = pairReadyToSwitch();
    app()->instance(SwitchOverLauncher::class, new class extends SwitchOverLauncher
    {
        public function start(): void
        {
            app(NodeManager::class)->switchOver(fromPage: true);
        }
    });

    $page = Livewire::actingAs($admin = systemAdmin())->test('pages::node')->call('confirmSwitchOver');

    $page->set('password', 'wrong')->call('switchOver')->assertHasErrors(['password']);
    expect($node->refresh()->isPrimary())->toBeTrue();

    $page->set('password', 'password')->call('switchOver')->assertRedirect(route('login', ['node' => 'switched']));
    expect($node->refresh()->isStandby())->toBeTrue();
    expect(AuditLog::where('action', 'node.demoted')->latest('created_at')->first())
        ->user_id->toBe($admin->id)
        ->details->toMatchArray(['by' => $admin->email]);
    $this->assertGuest();
});

test('a switchover that is taken back says why in the dialog and keeps the admin signed in', function () {
    pairReadyToSwitch(fn (FakePair $pair) => $pair->onPromote = fn () => ['promoted' => false, 'reason' => 'Could not start ZeroTier.']);
    app()->instance(SwitchOverLauncher::class, new class extends SwitchOverLauncher
    {
        public function start(): void
        {
            app(NodeManager::class)->switchOver(fromPage: true);
        }
    });

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->call('confirmSwitchOver')
        ->set('password', 'password')
        ->call('switchOver')
        ->assertNoRedirect()
        ->assertSee('The switchover did not go through')
        ->assertSee('Could not start ZeroTier.');

    $this->assertAuthenticated();
});

test('the dialog lists why the other node is not ready and offers no button', function () {
    pairReadyToSwitch(fn (FakePair $pair) => $pair->peerOverrides = ['zerotier_version' => '1.14.0']);

    Livewire::actingAs(systemAdmin())->test('pages::node')
        ->call('confirmSwitchOver')
        ->assertSee('The other node is not ready to take over')
        ->assertSee('1.16.2 here, 1.14.0 there')
        ->assertDontSeeHtml('wire:click="switchOver"');
});

test('an unresolved switchover is shown on the standby until the other node is seen as primary', function () {
    $node = useNode(['role' => 'standby', 'operator_email' => 'operator@standby.local', 'switch' => ['status' => 'unresolved', 'message' => 'Check syd01 now.', 'at' => now()->timestamp]]);
    fakeHelper([]);
    $operator = User::factory()->create(['email' => 'operator@standby.local']);

    Livewire::actingAs($operator)->test('pages::node')->assertSee('The switchover needs your attention')->assertSee('Check syd01 now.');

    $node->put(['peer' => ['reachable' => true, 'role' => 'primary', 'generation' => 2, 'zerotier_active' => true, 'checked_at' => now()->timestamp, 'error' => null]]);

    Livewire::actingAs($operator)->test('pages::node')->assertDontSee('The switchover needs your attention');
});

test('a switchover cut off halfway is flagged, one still running is not', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1, 'switch' => ['status' => 'running', 'message' => '', 'at' => now()->timestamp]]);
    fakeHelper([]);
    $admin = systemAdmin();

    Livewire::actingAs($admin)->test('pages::node')->assertSee('The last switchover was cut off');

    $lock = holdOperationLock($node);
    Livewire::actingAs($admin)->test('pages::node')->assertSee('A switchover is under way')->assertDontSee('was cut off');
    fclose($lock);
});

test('every helper command the app runs is allowed by the root helper and its sudo rules', function () {
    $script = File::get(base_path('bin/wiretier-node'));
    $commands = (new ReflectionClassConstant(NodeHelper::class, 'COMMANDS'))->getValue();

    preg_match('/for tool in (status [a-z -]+); do/', $script, $match);
    expect(explode(' ', $match[1] ?? ''))->toEqualCanonicalizing($commands);

    foreach ($commands as $command) {
        expect($script)->toContain("        {$command}) cmd_");
    }

    expect($script)->toContain('NOPASSWD: %s remote promote');
});

test('the sign-in page offers no sign-up or password reset on a standby', function () {
    useNode(['role' => 'primary', 'generation' => 1]);
    $this->get('/login')->assertOk()->assertSee('Forgot your password?')->assertSee('Sign up');

    useNode(['role' => 'standby']);
    $this->get('/login')->assertOk()->assertDontSee('Forgot your password?')->assertDontSee('Sign up');
});

// ─── Wrong sign-in attempts on the standby ───────────────────────────

test('three wrong attempts within an hour on a standby raise an alert, at most once an hour', function () {
    $node = useNode(['role' => 'standby']);
    $attempt = fn () => $this->post('/login', ['email' => 'operator@standby.local', 'password' => 'wrong']);
    $public = fn () => json_decode(File::get($node->path('status.json')), true);

    $attempt();
    $attempt();
    expect($node->refresh()->get('signin_alert_at'))->toBeNull();

    $attempt();
    $first = $node->refresh()->get('signin_alert_at');
    expect($first)->not->toBeNull();
    expect($public())->toMatchArray(['signin_alert_at' => $first, 'signin_alert_count' => 3, 'signin_alert_ip' => '127.0.0.1']);
    expect($public())->not->toHaveKey('signin_failures');

    $this->travel(30)->minutes();
    $attempt();
    expect($node->refresh()->get('signin_alert_at'))->toBe($first);

    $this->travel(31)->minutes();
    $attempt();
    $attempt();
    expect($node->refresh()->get('signin_alert_at'))->toBeGreaterThan($first);
});

test('attempts spread out, or followed by a correct sign-in, raise no alert', function () {
    $node = useNode(['role' => 'standby']);
    User::factory()->create(['email' => 'operator@standby.local']);
    $attempt = fn (string $password) => $this->post('/login', ['email' => 'operator@standby.local', 'password' => $password]);

    foreach (range(1, 3) as $try) {
        $attempt('wrong');
        $this->travel(40)->minutes();
    }
    $attempt('password')->assertRedirect();
    $this->post('/logout');
    $attempt('wrong');
    $attempt('wrong');

    expect($node->refresh()->get('signin_alert_at'))->toBeNull();
});

test('wrong attempts on a primary raise no standby alert', function () {
    $node = useNode(['role' => 'primary', 'generation' => 1]);

    foreach (range(1, 4) as $try) {
        $this->post('/login', ['email' => 'someone@example.com', 'password' => 'wrong']);
    }

    expect($node->refresh()->get('signin_failures'))->toBeNull();
});

test('the primary emails system admins about a standby alert once, and audits it', function () {
    Mail::fake();
    $admin = systemAdmin();
    $node = useNode(['role' => 'primary', 'name' => 'syd01', 'generation' => 1, 'promoted_at' => now()->timestamp]);
    $alert = 1798111300;
    fakeHelper([
        'status' => ['helper_version' => NodeHelper::VERSION, 'zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 22],
        'peer-status' => function () use (&$alert) {
            $reply = peerReply('standby');
            $reply['node'] += ['signin_alert_at' => $alert, 'signin_alert_count' => 3, 'signin_alert_ip' => '203.0.113.9'];

            return $reply;
        },
    ]);

    app(NodeManager::class)->watch();
    app(NodeManager::class)->watch();

    $sent = fn () => Mail::queued(StandbySignInFailures::class, fn ($mail) => $mail->hasTo($admin->email))->count();
    expect($sent())->toBe(1);
    expect(AuditLog::where('action', 'node.standby_signin_failed')->sole()->details)
        ->toMatchArray(['node' => 'other', 'attempts' => 3, 'last_ip' => '203.0.113.9']);

    $alert += 3600;
    app(NodeManager::class)->watch();
    expect($sent())->toBe(2);
});

test('nonsense in the standby\'s report is dropped, and a mail failure never stops the role check', function () {
    systemAdmin();
    $node = useNode(['role' => 'primary', 'generation' => 1, 'promoted_at' => now()->timestamp]);
    $reply = peerReply('standby');
    $reply['node'] += ['signin_alert_at' => 1798111300, 'signin_alert_count' => 'many', 'signin_alert_ip' => '[x](https://evil.example)'];
    fakeHelper(['status' => ['helper_version' => NodeHelper::VERSION, 'zerotier_active' => true, 'peer_host' => '10.0.0.2', 'peer_port' => 22], 'peer-status' => $reply]);
    Mail::shouldReceive('to')->andThrow(new RuntimeException('mail is down'));

    expect(app(NodeManager::class)->watch())->toBe('Primary; ZeroTier is running.');
    expect($node->refresh()->get('peer'))->toMatchArray(['signin_alert_count' => 0, 'signin_alert_ip' => null]);
    expect($node->get('signin_alert_reported'))->toBeNull();
    expect(AuditLog::where('action', 'node.standby_signin_failed')->exists())->toBeFalse();
});

test('the sign-in alert email gives the facts, with the node name as inert text', function () {
    $mail = new StandbySignInFailures('[click](https://evil.example)', 3, '203.0.113.9', 1798111300);

    $mail->assertSeeInHtml('3 wrong attempts');
    $mail->assertSeeInHtml('203.0.113.9');
    $mail->assertDontSeeInHtml('href="https://evil.example"', false);
});
