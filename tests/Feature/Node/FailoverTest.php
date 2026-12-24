<?php

use App\Http\Middleware\RestrictStandbyNode;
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
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;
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

function peerReply(?string $role, int $generation = 1, bool $zerotier = false, ?int $promotedAt = null): array
{
    return [
        'node' => $role ? ['role' => $role, 'name' => 'other', 'generation' => $generation, 'promoted_at' => $promotedAt] : null,
        'zerotier_active' => $zerotier,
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
