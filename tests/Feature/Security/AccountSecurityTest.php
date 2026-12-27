<?php

use App\Models\AuditLog;
use App\Models\TeamUser;
use App\Models\User;
use App\Models\ZerotierToken;
use App\Rules\SafeControllerHost;
use App\Services\Node\NodeState;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Validator;
use Laravel\Fortify\Actions\ConfirmTwoFactorAuthentication;
use Laravel\Fortify\Actions\DisableTwoFactorAuthentication;
use Laravel\Fortify\Actions\EnableTwoFactorAuthentication;
use Laravel\Fortify\Actions\GenerateNewRecoveryCodes;
use Laravel\Fortify\Fortify;
use Laravel\Fortify\TwoFactorAuthenticationProvider;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

// ─── Audit log ───────────────────────────────────────────────────────

test('a failed sign-in is recorded without the password or a claim about who it was', function () {
    $user = User::factory()->create();

    $this->post('/login', ['email' => $user->email, 'password' => 'Wrong-Secret-1']);

    $log = AuditLog::where('action', 'auth.login_failed')->sole();
    expect($log->user_id)->toBeNull();
    expect($log->team_id)->toBeNull();
    expect($log->resource_id)->toBe((string) $user->id);
    expect($log->ip_address)->toBe('127.0.0.1');
    expect($log->details)->toEqual(['email' => $user->email, 'account_exists' => true]);
    expect(json_encode($log->getAttributes()))->not->toContain('Wrong-Secret-1');
});

test('a password typed into the email field is not written down', function () {
    $this->post('/login', ['email' => 'My-Real-Passw0rd!', 'password' => 'x']);

    $log = AuditLog::where('action', 'auth.login_failed')->sole();
    expect($log->details)->toEqual(['email' => '(not an email address)', 'account_exists' => false]);
});

test('a flood of failed sign-ins can not fill the audit log', function () {
    for ($i = 0; $i < 40; $i++) {
        event(new Failed('web', null, ['email' => "guess{$i}@example.com"]));
    }

    $logs = AuditLog::where('action', 'auth.login_failed')->get();
    expect($logs)->toHaveCount(30);
    expect($logs->filter(fn ($log) => isset($log->details['note'])))->toHaveCount(1);
});

test('changing and resetting a password are recorded', function () {
    $user = User::factory()->create(['current_team' => SecurityTestSeeder::ALPHA_TEAM_ID]);

    Livewire::actingAs($user)->test('pages::settings.security')
        ->set('current_password', 'password')
        ->set('password', 'New-Password-123!')
        ->set('password_confirmation', 'New-Password-123!')
        ->call('updatePassword')
        ->assertHasNoErrors();

    expect(AuditLog::where('action', 'auth.password_changed')->sole())
        ->user_id->toBe((string) $user->id)
        ->team_id->toBeNull();

    auth()->logout();
    $this->post('/reset-password', [
        'token' => Password::createToken($user), 'email' => $user->email,
        'password' => 'Other-Password-123!', 'password_confirmation' => 'Other-Password-123!',
    ])->assertSessionHasNoErrors();

    expect(AuditLog::where('action', 'auth.password_reset')->sole()->user_id)->toBe((string) $user->id);
});

test('a refused password change is not recorded as one', function () {
    Livewire::actingAs(User::factory()->create())->test('pages::settings.security')
        ->set('current_password', 'wrong')
        ->set('password', 'New-Password-123!')
        ->set('password_confirmation', 'New-Password-123!')
        ->call('updatePassword')
        ->assertHasErrors(['current_password']);

    expect(AuditLog::where('action', 'auth.password_changed')->exists())->toBeFalse();
});

test('two-factor changes are recorded, but clearing an unfinished setup is not', function () {
    $user = User::factory()->create();
    $count = fn (string $action) => AuditLog::where('action', $action)->where('user_id', $user->id)->count();

    app(EnableTwoFactorAuthentication::class)($user);
    app(DisableTwoFactorAuthentication::class)($user);
    expect($count('auth.two_factor_disabled'))->toBe(0);

    app(EnableTwoFactorAuthentication::class)($user);
    $secret = Fortify::currentEncrypter()->decrypt($user->two_factor_secret);
    app(ConfirmTwoFactorAuthentication::class)($user, app(Google2FA::class)->getCurrentOtp($secret));
    app(GenerateNewRecoveryCodes::class)($user);
    app(DisableTwoFactorAuthentication::class)($user);

    expect($count('auth.two_factor_enabled'))->toBe(1);
    expect($count('auth.recovery_codes_regenerated'))->toBe(1);
    expect($count('auth.two_factor_disabled'))->toBe(1);
});

test('a wrong two-factor code and a used recovery code are recorded', function () {
    $user = User::factory()->withTwoFactor()->create();
    $user->forceFill([
        'two_factor_secret' => encrypt(app(Google2FA::class)->generateSecretKey()),
        'two_factor_recovery_codes' => encrypt(json_encode(['recovery-one'])),
    ])->save();
    $this->post('/login', ['email' => $user->email, 'password' => 'password'])->assertRedirect(route('two-factor.login'));

    $this->post(route('two-factor.login.store'), ['code' => '000000']);
    expect(AuditLog::where('action', 'auth.two_factor_failed')->sole())
        ->user_id->toBeNull()
        ->resource_id->toBe((string) $user->id);

    $this->post(route('two-factor.login.store'), ['recovery_code' => 'recovery-one']);
    $this->assertAuthenticatedAs($user->fresh());
    $log = AuditLog::where('action', 'auth.recovery_code_used')->sole();
    expect(json_encode($log->details))->not->toContain('recovery-one');
});

test('only system admins see these entries, and the page copes with every kind of detail', function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);
    AuditLog::record('team.deleted', 'team', 'x', ['name' => 'Gone', 'released_networks' => ['aaaa000001abcdef']]);
    event(new Failed('web', null, ['email' => 'guess@example.com']));

    Livewire::actingAs(User::where('email', 'superadmin@security-test.local')->first())->test('pages::settings.audit-log')
        ->assertSee('auth.login_failed')->assertSee('Not signed in')->assertSee('aaaa000001abcdef')->assertSee('High Availability');

    $teamAdmin = User::find(TeamUser::where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->where('role', 'admin')->value('user_id'));
    $teamAdmin->update(['current_team' => SecurityTestSeeder::ALPHA_TEAM_ID]);
    Livewire::actingAs($teamAdmin)->test('pages::settings.audit-log')->assertDontSee('auth.login_failed');
});

// ─── Two-factor guessing ─────────────────────────────────────────────

test('two-factor guesses are capped per hour, and changing the password lifts the block', function () {
    $user = User::factory()->withTwoFactor()->create();
    $user->forceFill(['two_factor_secret' => encrypt(app(Google2FA::class)->generateSecretKey())])->save();
    $signIn = fn ($password) => $this->post('/login', ['email' => $user->email, 'password' => $password]);
    $guess = fn () => $this->post(route('two-factor.login.store'), ['code' => '000000']);
    $signIn('password')->assertRedirect(route('two-factor.login'));

    // Five a minute gets through for four minutes, then the hour is used up.
    foreach (range(1, 4) as $minute) {
        foreach (range(1, 5) as $attempt) {
            expect($guess()->status())->not->toBe(429);
        }
        $this->travel(61)->seconds();
    }
    $guess()->assertStatus(429);

    $user->update(['password' => 'a-new-password']);
    $signIn('a-new-password');
    expect($guess()->status())->not->toBe(429);
});

// ─── The last system admin ───────────────────────────────────────────

/** The seeded system admin, as the only member of the admin team. */
function onlySystemAdmin(): User
{
    test()->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);
    $admin = User::where('email', 'superadmin@security-test.local')->first();
    TeamUser::where('team_id', SecurityTestSeeder::ADMIN_TEAM_ID)->where('user_id', '!=', $admin->id)->delete();

    return $admin;
}

function secondSystemAdmin(?string $expires = null): User
{
    $user = User::factory()->create();
    TeamUser::create(['team_id' => SecurityTestSeeder::ADMIN_TEAM_ID, 'user_id' => $user->id, 'role' => 'admin', 'expires' => $expires]);

    return $user;
}

test('the only system admin can not delete their account', function () {
    $admin = onlySystemAdmin();
    secondSystemAdmin(expires: now()->subDay()->format('Y-m-d'));

    Livewire::actingAs($admin)->test('pages::settings.delete-user-modal')
        ->set('password', 'password')->call('deleteUser')->assertHasErrors(['password']);

    expect(User::find($admin->id))->not->toBeNull();
    $this->assertAuthenticated();
});

test('a system admin can delete their account when another one remains', function () {
    $admin = onlySystemAdmin();
    secondSystemAdmin();

    Livewire::actingAs($admin)->test('pages::settings.delete-user-modal')
        ->set('password', 'password')->call('deleteUser')->assertHasNoErrors();

    expect(User::find($admin->id))->toBeNull();
});

test('the only system admin can not leave, be removed or be given an expiry', function () {
    $admin = onlySystemAdmin();
    $membership = fn () => TeamUser::where('team_id', SecurityTestSeeder::ADMIN_TEAM_ID)->where('user_id', $admin->id)->first();
    $page = Livewire::actingAs($admin)->test('pages::settings.team', ['id' => SecurityTestSeeder::ADMIN_TEAM_ID]);

    $page->call('leaveTeam');
    expect($membership())->not->toBeNull();

    $page->call('removeUserModal', $admin->id)->call('removeUser');
    expect($membership())->not->toBeNull();

    $page->call('changeExpiryModal', $membership()->id)->set('change_user_expiry', '2020-01-01')->call('changeExpiry');
    expect($membership()->expires)->toBeNull();

    secondSystemAdmin();
    $page->call('leaveTeam');
    expect($membership())->toBeNull();
});

// ─── Controller addresses ────────────────────────────────────────────

test('plain http is only accepted for a controller on a private address', function (string $host, bool $allowed) {
    expect(Validator::make(['host' => $host], ['host' => new SafeControllerHost])->passes())->toBe($allowed);
})->with([
    ['http://localhost:9993', true], ['http://127.0.0.1:9993', true], ['http://[::1]:9993', true], ['http://[fd00::5]:9993', true],
    ['http://10.0.0.1:9993', true], ['http://172.20.1.1:9993', true], ['http://192.168.1.4:9993', true], ['http://100.100.4.2:9993', true],
    ['http://zerotier:9993', true], ['http://controller.internal:9993', true], ['https://controller.example.com', true],
    ['http://controller.example.com:9993', false], ['http://203.0.114.9:9993', false], ['http://100.128.0.1:9993', false],
    ['http://[2606:4700::1111]:9993', false], ['http://localhost.example.com', false], ['http://10.0.0.1.example.com', false],
    ['http://localhost@evil.example.com', false],
]);

test('an existing controller on a public http address can still be renamed, but not newly added', function () {
    Http::preventStrayRequests();
    $this->actingAs(onlySystemAdmin());
    $token = ZerotierToken::first();
    $token->forceFill(['host' => 'http://controller.example.com:9993'])->save();

    Livewire::test('pages::zerotier.tokens')
        ->call('editTokenModal', $token->id)->set('edit_name', 'Renamed')->call('updateToken')->assertHasNoErrors();
    expect($token->refresh()->name)->toBe('Renamed');

    Livewire::test('pages::zerotier.tokens')
        ->set('new_name', 'New')->set('new_token', 'secret')->set('new_host', 'http://other.example.com:9993')
        ->call('addToken')->assertHasErrors(['new_host']);
});

// ─── Links in emails ─────────────────────────────────────────────────

test('in production, emailed links ignore a forged Host header', function () {
    Notification::fake();
    config(['app.url' => 'https://wiretier.example']);
    app()->detectEnvironment(fn () => 'production');
    $user = User::factory()->unverified()->create()->fresh();

    $this->withSession(['_token' => 'token'])
        ->post('http://attacker.example/forgot-password', ['email' => $user->email, '_token' => 'token'])
        ->assertSessionHasNoErrors()->assertSessionHas('status');

    Notification::assertSentTo($user, ResetPassword::class, function ($notification) use ($user) {
        $url = $notification->toMail($user)->actionUrl;

        return str_starts_with($url, 'https://wiretier.example/reset-password/');
    });

    $url = (new VerifyEmail)->toMail($user)->actionUrl;
    expect($url)->toStartWith('https://wiretier.example/email/verify/');
    expect(url('/after'))->toStartWith('http://attacker.example');

    // The signature holds on the real address, so the link works.
    $this->actingAs($user)->get($url)->assertRedirect();
    expect($user->refresh()->hasVerifiedEmail())->toBeTrue();
});

// ─── Two-factor on the standby sign-in ───────────────────────────────

/** A node with a real standby database and operator account. */
function nodeWithOperator(string $role = 'standby'): NodeState
{
    $directory = sys_get_temp_dir().'/wiretier-2fa-test-'.bin2hex(random_bytes(6));
    config(['wiretier.node.state_path' => $directory, 'database.connections.standby.database' => $directory.'-standby.sqlite']);
    app()->forgetInstance(NodeState::class);
    DB::purge('standby');
    Artisan::call('node:init', ['--role' => $role]);

    return app(NodeState::class)->refresh();
}

function operatorAccount(): User
{
    return User::on('standby')->where('email', 'operator@standby.local')->first();
}

afterEach(function () {
    if (str_contains((string) config('wiretier.node.state_path'), 'wiretier-2fa-test-')) {
        DB::purge('standby');
        File::deleteDirectory(config('wiretier.node.state_path'));
        File::delete(config('database.connections.standby.database'));
    }
});

test('two-factor is added to the standby sign-in only once a code proves it works', function (string $role) {
    nodeWithOperator($role);
    $secret = app(Google2FA::class)->generateSecretKey();
    app()->instance(Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider::class, new class(app(Google2FA::class), $secret) extends TwoFactorAuthenticationProvider
    {
        public function __construct($engine, private string $secret)
        {
            parent::__construct($engine);
        }

        public function generateSecretKey(int $secretLength = 16)
        {
            return $this->secret;
        }
    });

    $this->artisan('node:two-factor')
        ->expectsOutputToContain($secret)
        ->expectsQuestion('Enter the 6-digit code it shows', 'abc')
        ->expectsQuestion('Enter the 6-digit code it shows', '')
        ->expectsQuestion('Enter the 6-digit code it shows', '12')
        ->expectsOutputToContain('Nothing was changed')
        ->assertFailed();
    expect(operatorAccount()->two_factor_secret)->toBeNull();

    $this->artisan('node:two-factor')
        ->expectsQuestion('Enter the 6-digit code it shows', app(Google2FA::class)->getCurrentOtp($secret))
        ->expectsOutputToContain('Recovery codes')
        ->assertSuccessful();
    expect(operatorAccount()->hasEnabledTwoFactorAuthentication())->toBeTrue();
    expect(operatorAccount()->recoveryCodes())->toHaveCount(8);

    // A lost phone never locks the operator out for good.
    $this->artisan('node:init --reset-operator')->assertSuccessful();
    expect(operatorAccount()->hasEnabledTwoFactorAuthentication())->toBeFalse();
})->with(['standby', 'primary']);

test('the standby asks for the second factor at sign-in', function () {
    nodeWithOperator();
    $default = config('database.default');
    $secret = app(Google2FA::class)->generateSecretKey();
    operatorAccount()->forceFill([
        'password' => 'operator-password', 'two_factor_secret' => encrypt($secret),
        'two_factor_recovery_codes' => encrypt('[]'), 'two_factor_confirmed_at' => now(),
    ])->save();

    try {
        config(['database.default' => 'standby']);

        $this->post('/login', ['email' => 'operator@standby.local', 'password' => 'operator-password'])->assertRedirect(route('two-factor.login'));
        $this->assertGuest();
        $this->get(route('node.console'))->assertRedirect(route('login'));

        $this->get(route('two-factor.login'))->assertOk();
        $this->post(route('two-factor.login.store'), ['code' => app(Google2FA::class)->getCurrentOtp($secret)])->assertRedirect();
        $this->assertAuthenticated();
    } finally {
        config(['database.default' => $default]);
    }
});

test('two-factor can not be set up on a machine with no standby sign-in', function () {
    config(['wiretier.node.state_path' => sys_get_temp_dir().'/wiretier-2fa-test-none']);
    app()->forgetInstance(NodeState::class);

    $this->artisan('node:two-factor')->expectsOutputToContain('no standby sign-in yet')->assertFailed();
});
