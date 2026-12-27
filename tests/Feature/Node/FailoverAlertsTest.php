<?php

use App\Mail\FailoverStatusChanged;
use App\Mail\StandbySignInFailures;
use App\Models\AuditLog;
use App\Models\TeamUser;
use App\Models\User;
use App\Services\Node\FailoverAlerts;
use App\Services\Node\NodeHelper;
use App\Services\Node\NodeState;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Process;

/** The two machines as this node sees them. Change the fields, then call minute(). */
class WatchedPair
{
    public NodeState $node;

    public bool $localZerotier;

    public bool $reachable = true;

    public string $peerRole;

    public bool $peerZerotier;

    public bool $peerScheduler = true;

    public bool $copying = true;

    public array $peerEmails = [];

    public function __construct(string $role)
    {
        $directory = sys_get_temp_dir().'/wiretier-alerts-test-'.bin2hex(random_bytes(6));
        config(['wiretier.node.state_path' => $directory, 'wiretier.node.helper' => base_path('bin/wiretier-node')]);
        app()->forgetInstance(NodeState::class);
        $this->node = app(NodeState::class);
        $this->node->put(['role' => $role, 'name' => 'here', 'generation' => 1, 'promoted_at' => now()->timestamp]);

        $this->localZerotier = $role === 'primary';
        $this->peerRole = $role === 'primary' ? 'standby' : 'primary';
        $this->peerZerotier = $role !== 'primary';

        Process::preventStrayProcesses();
        Process::fake([
            "*wiretier-node' 'status'" => fn () => Process::result(json_encode(['helper_version' => NodeHelper::VERSION, 'zerotier_active' => $this->localZerotier, 'zerotier_version' => '1.16.2', 'peer_host' => '10.0.0.2', 'peer_port' => 22])),
            "*wiretier-node' 'peer-status'" => fn () => $this->reachable
                ? Process::result(json_encode([
                    'node' => ['role' => $this->peerRole, 'name' => 'there', 'generation' => 1, 'scheduler_at' => $this->peerScheduler ? now()->timestamp : 1, 'alert_emails' => $this->peerEmails],
                    'helper_version' => NodeHelper::VERSION, 'zerotier_active' => $this->peerZerotier, 'zerotier_version' => '1.16.2',
                ]))
                : Process::result(errorOutput: 'wiretier-node: the other node could not be reached over SSH', exitCode: 1),
            "*wiretier-node' 'zt-start'" => fn () => Process::result(errorOutput: 'wiretier-node: it will not start', exitCode: 1),
        ]);
    }

    /** Let time pass, with cron running the check every minute. */
    public function minutes(int $count): void
    {
        for ($i = 0; $i < $count; $i++) {
            test()->travel(1)->minutes();

            if ($this->copying) {
                $this->node->isPrimary()
                    ? $this->node->put(['last_push_ok_at' => now()->timestamp])
                    : $this->receiveCopy();
            }

            test()->artisan('node:watch');
        }
    }

    private function receiveCopy(): void
    {
        File::ensureDirectoryExists($this->node->path('inbox'));
        File::put($this->node->path('inbox/meta.json'), '{"role":"primary","generation":1}');
        File::put($this->node->path('inbox/received_at'), (string) now()->timestamp);
    }
}

function alertAdmin(): User
{
    test()->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);
    $admin = User::where('email', 'superadmin@security-test.local')->first();
    TeamUser::where('team_id', SecurityTestSeeder::ADMIN_TEAM_ID)->where('user_id', '!=', $admin->id)->delete();

    return $admin;
}

/** @return list<FailoverStatusChanged> */
function failoverEmails(): array
{
    return Mail::queued(FailoverStatusChanged::class)->values()->all();
}

beforeEach(fn () => Mail::fake());

afterEach(function () {
    if (str_contains((string) config('wiretier.node.state_path'), 'wiretier-alerts-test-')) {
        File::deleteDirectory(config('wiretier.node.state_path'));
    }
});

test('a healthy pair sends nothing, from either node', function (string $role) {
    alertAdmin();
    $pair = new WatchedPair($role);
    $pair->peerEmails = ['admin@example.com'];

    $pair->minutes(30);

    expect(failoverEmails())->toBe([]);
})->with(['primary', 'standby']);

test('the primary emails admins about a problem with the standby', function (Closure $break, string $text) {
    $admin = alertAdmin();
    $pair = new WatchedPair('primary');
    $pair->minutes(2);

    $break($pair);
    $pair->minutes(20);

    $emails = failoverEmails();
    expect($emails)->toHaveCount(1);
    expect($emails[0]->hasTo($admin->email))->toBeTrue();
    expect($emails[0]->solved)->toBeFalse();
    expect(implode(' ', $emails[0]->problems))->toContain($text);
})->with([
    'unreachable' => [fn (WatchedPair $pair) => [$pair->reachable = false, $pair->copying = false], 'standby cannot be reached'],
    'scheduler' => [fn (WatchedPair $pair) => $pair->peerScheduler = false, 'scheduler is not running on the standby'],
    'copies' => [fn (WatchedPair $pair) => $pair->copying = false, 'No copy has reached the standby'],
    'no ZeroTier here' => [fn (WatchedPair $pair) => $pair->localZerotier = false, 'ZeroTier is not running on this node'],
]);

test('the standby emails the admins it was told about when the primary is in trouble', function (Closure $break, string $text) {
    $pair = new WatchedPair('standby');
    $pair->peerEmails = ['admin@example.com', 'second@example.com'];
    $pair->minutes(2);

    // The primary is gone, and with it the list.
    $pair->peerEmails = [];
    $break($pair);
    $pair->minutes(20);

    $emails = failoverEmails();
    expect($emails)->toHaveCount(2);
    expect($emails[0]->hasTo('admin@example.com'))->toBeTrue();
    expect($emails[1]->hasTo('second@example.com'))->toBeTrue();
    expect(implode(' ', $emails[0]->problems))->toContain($text);
})->with([
    'down' => [fn (WatchedPair $pair) => [$pair->reachable = false, $pair->copying = false], 'primary cannot be reached'],
    'no ZeroTier' => [fn (WatchedPair $pair) => $pair->peerZerotier = false, 'ZeroTier is not running on the primary'],
    'no primary' => [fn (WatchedPair $pair) => [$pair->peerRole = 'standby', $pair->peerZerotier = false], 'Neither node is the primary'],
    'no copies' => [fn (WatchedPair $pair) => $pair->copying = false, 'No copy has arrived'],
]);

test('a reboot of the other node is too short to be worth an email', function () {
    alertAdmin();
    $pair = new WatchedPair('primary');
    $pair->minutes(1);

    $pair->reachable = false;
    $pair->minutes(4);
    $pair->reachable = true;
    $pair->minutes(20);

    expect(failoverEmails())->toBe([]);
});

test('recovery is emailed once it has lasted, and a flapping link does not send a stream', function () {
    alertAdmin();
    $pair = new WatchedPair('primary');

    $pair->reachable = false;
    $pair->minutes(8);
    expect(failoverEmails())->toHaveCount(1);

    foreach (range(1, 5) as $flap) {
        $pair->reachable = true;
        $pair->minutes(2);
        $pair->reachable = false;
        $pair->minutes(7);
    }
    expect(failoverEmails())->toHaveCount(1);

    $pair->reachable = true;
    $pair->minutes(10);
    expect(failoverEmails())->toHaveCount(2);
    expect(failoverEmails()[1]->solved)->toBeTrue();
});

test('a second problem is emailed as well, and one left alone is repeated after a day', function () {
    alertAdmin();
    $pair = new WatchedPair('primary');
    $pair->peerScheduler = false;
    $pair->minutes(7);

    $pair->copying = false;
    $pair->minutes(20);
    expect(failoverEmails())->toHaveCount(2);
    expect(failoverEmails()[1]->problems)->toHaveCount(2);

    $this->travel(24)->hours();
    $pair->minutes(3);
    expect(failoverEmails())->toHaveCount(3);
});

test('problems from before a role change are forgotten', function () {
    alertAdmin();
    $pair = new WatchedPair('primary');
    $pair->reachable = false;
    $pair->minutes(7);
    expect(failoverEmails())->toHaveCount(1);

    $pair->node->put(['role' => 'standby']);
    $pair->localZerotier = false;
    $pair->reachable = true;
    $pair->peerRole = 'primary';
    $pair->peerZerotier = true;
    $pair->minutes(10);

    expect(failoverEmails())->toHaveCount(1);
});

test('nothing is reported while a role change is running', function () {
    alertAdmin();
    $pair = new WatchedPair('primary');
    $pair->reachable = false;
    $pair->minutes(4);

    $lock = fopen($pair->node->path('operation.lock'), 'c');
    flock($lock, LOCK_EX);
    $pair->minutes(10);
    expect(failoverEmails())->toBe([]);
    fclose($lock);
});

test('one refused address does not cost the others their email, nor repeat it', function () {
    $pair = new WatchedPair('standby');
    $pair->node->put(['alert_emails' => ['bad@example.com', 'good@example.com']]);
    $pair->reachable = false;
    $good = 0;
    Mail::swap(new class($good)
    {
        public function __construct(public int &$good) {}

        public function to($email)
        {
            throw_if($email === 'bad@example.com', new RuntimeException('refused'));
            $this->good++;

            return new class
            {
                public function queue($mail) {}
            };
        }
    });

    $pair->minutes(15);

    expect($good)->toBe(1);
});

test('an email that can not be sent is tried again', function () {
    $pair = new WatchedPair('standby');
    $pair->node->put(['alert_emails' => ['admin@example.com']]);
    $pair->reachable = false;
    $working = Mail::getFacadeRoot();
    Mail::shouldReceive('to')->andThrow(new RuntimeException('mail is down'));
    $pair->minutes(8);

    Mail::swap($working);
    $pair->minutes(1);

    expect(failoverEmails())->toHaveCount(1);
});

// ─── Wrong sign-in attempts on the standby ───────────────────────────

test('the standby itself emails admins about wrong sign-in attempts, with the primary up or down', function (bool $primaryUp) {
    $pair = new WatchedPair('standby');
    $pair->peerEmails = ['admin@example.com'];
    $pair->minutes(1);
    $pair->reachable = $primaryUp;

    foreach (range(1, 3) as $try) {
        $this->post('/login', ['email' => 'operator@standby.local', 'password' => 'wrong']);
    }
    Mail::assertNotQueued(StandbySignInFailures::class);

    $pair->minutes(3);

    $emails = Mail::queued(StandbySignInFailures::class);
    expect($emails)->toHaveCount(1);
    expect($emails[0]->hasTo('admin@example.com'))->toBeTrue();
    expect($emails[0])->node->toBe('here')->attempts->toBe(3)->ip->toBe('127.0.0.1');
})->with(['primary up' => true, 'primary down' => false]);

test('a sign-in alert that can not be sent is tried again and does not stop the failover checks', function () {
    $pair = new WatchedPair('standby');
    $pair->node->put(['alert_emails' => ['admin@example.com'], 'signin_alert_at' => now()->timestamp, 'signin_alert_count' => 3, 'signin_alert_ip' => null]);
    $pair->reachable = false;
    $working = Mail::getFacadeRoot();
    Mail::shouldReceive('to')->andThrow(new RuntimeException('mail is down'));
    $pair->minutes(3);
    expect($pair->node->refresh()->get('failover_alert.since'))->toHaveKey('unreachable');

    Mail::swap($working);
    $pair->minutes(2);

    expect(Mail::queued(StandbySignInFailures::class))->toHaveCount(1);
});

test('the primary shares admin addresses in a status the root helper accepts', function () {
    $admin = alertAdmin();
    $pair = new WatchedPair('primary');
    $pair->minutes(1);

    $status = File::get($pair->node->path('status.json'));
    expect(json_decode($status, true)['alert_emails'])->toBe([$admin->email]);

    // The helper drops a status over 4096 bytes or with nested braces, and
    // with it the role. The worst list allowed has to stay well inside that.
    $worst = FailoverAlerts::usableAddresses([
        'br{ace}@example.com', '"quo\\ted"@example.com', 'not an address', ['x'], str_repeat('a', 64).'@'.str_repeat('b', 60).'.example.com',
        ...array_map(fn ($i) => str_pad((string) $i, 60, 'a').'@'.str_repeat('b', 50).'.com', range(10, 40)),
    ]);
    expect($worst)->toHaveCount(10);
    $pair->node->put(['alert_emails' => $worst]);
    $status = str_replace(["\n", "\r"], '', File::get($pair->node->path('status.json')));
    expect(strlen($status))->toBeLessThan(3000);
    expect($status)->toMatch('/^\{[^{}]*\}$/');
});

test('the email shows machine messages as inert text', function () {
    $mail = new FailoverStatusChanged('syd01', 'primary', ['Reported: [click](https://evil.example)']);

    $mail->assertHasSubject(config('app.name').' failover needs attention');
    $mail->assertSeeInHtml('syd01');
    $mail->assertDontSeeInHtml('href="https://evil.example"', false);
    (new FailoverStatusChanged('syd01', 'primary', [], solved: true))->assertSeeInHtml('Failover Is Healthy Again');
});

// ─── Audit log retention ─────────────────────────────────────────────

test('audit entries over two years old are deleted, and the log says so', function () {
    AuditLog::create(['action' => 'team.created', 'created_at' => now()->subMonths(24)->subDay()]);
    AuditLog::create(['action' => 'team.updated', 'created_at' => now()->subMonths(24)->addDay()]);
    AuditLog::create(['action' => 'team.deleted']);

    $this->artisan('audit:prune')->assertSuccessful();

    expect(AuditLog::pluck('action')->sort()->values()->all())->toBe(['audit.pruned', 'team.deleted', 'team.updated']);
    expect(AuditLog::where('action', 'audit.pruned')->sole()->details)->toMatchArray(['entries' => 1, 'months_kept' => 24]);

    // Nothing to do leaves no entry.
    $this->artisan('audit:prune')->assertSuccessful();
    expect(AuditLog::where('action', 'audit.pruned')->count())->toBe(1);
});

test('audit entries are kept forever when retention is off or nonsense', function (mixed $months) {
    config(['wiretier.audit_retention_months' => $months]);
    AuditLog::create(['action' => 'team.created', 'created_at' => Carbon::parse('2001-01-01')]);

    $this->artisan('audit:prune')->assertSuccessful();

    expect(AuditLog::count())->toBe(1);
})->with([0, -5, 'abc', null]);

test('the audit prune runs nightly, but not on a standby', function () {
    $event = collect(app(Schedule::class)->events())->first(fn ($event) => str_contains((string) $event->command, 'audit:prune'));

    expect($event->expression)->toBe('15 3 * * *');
    expect($event->filtersPass(app()))->toBeTrue();

    new WatchedPair('standby');
    expect($event->filtersPass(app()))->toBeFalse();
});
