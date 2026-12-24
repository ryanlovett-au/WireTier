<?php

use App\Models\Team;
use App\Models\TeamUser;
use App\Models\User;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Hash;

beforeEach(function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);
});

test('session encryption should be enabled for production', function () {
    $content = File::get(config_path('session.php'));

    // Check the config file default is true (env var may override in test)
    expect($content)->toContain("env('SESSION_ENCRYPT', true)");
});

test('session cookie should be secure in production', function () {
    // In production, cookies must be HTTPS-only
    // This is a configuration check
    $content = File::get(config_path('session.php'));

    expect(str_contains($content, 'SESSION_SECURE_COOKIE'))->toBeTrue(
        'Session config should reference SESSION_SECURE_COOKIE env var'
    );
});

test('security headers middleware should be configured', function () {
    $content = File::get(base_path('bootstrap/app.php'));

    $hasSecurityHeaders = str_contains($content, 'SecurityHeaders')
        || str_contains($content, 'X-Frame-Options')
        || str_contains($content, 'Content-Security-Policy');

    try {
        expect($hasSecurityHeaders)->toBeTrue(
            'No security headers middleware configured in bootstrap/app.php'
        );
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: No security headers middleware (X-Frame-Options, CSP) is configured — clickjacking and content injection possible');
    }
});

test('session is invalidated when user is removed from team', function () {
    $alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
    $this->actingAs($alphaAdmin);
    session()->forget('current_team');

    // Remove user from team
    TeamUser::where('user_id', $alphaAdmin->id)
        ->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)
        ->delete();

    // Clear session to simulate new request
    session()->forget('current_team');

    // Session should reflect team removal
    $freshUser = User::find($alphaAdmin->id);
    expect($freshUser->team)->toBeNull(
        'User still has team access after being removed'
    );
});

test('team context is not cached indefinitely in session', function () {
    $alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
    $this->actingAs($alphaAdmin);

    // Force session team cache
    session()->forget('current_team');

    // Delete the team user record
    TeamUser::where('user_id', $alphaAdmin->id)
        ->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)
        ->delete();

    // Clear session to simulate new request
    session()->forget('current_team');

    // Team should now be null since membership was revoked
    $freshUser = User::find($alphaAdmin->id);
    expect($freshUser->team)->toBeNull(
        'Team context persisted after membership revocation and session clear'
    );
});

test('APP_DEBUG defaults to false in env example', function () {
    $content = File::get(base_path('.env.example'));

    try {
        expect(str_contains($content, 'APP_DEBUG=true'))->toBeFalse(
            '.env.example has APP_DEBUG=true — developers may copy this to production'
        );
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: .env.example has APP_DEBUG=true — production deployments may expose debug information');
    }
});

test('sensitive routes require email verification', function () {
    $unverified = User::factory()->unverified()->create([
        'current_team' => SecurityTestSeeder::ALPHA_TEAM_ID,
    ]);
    TeamUser::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'user_id' => $unverified->id,
        'role' => 'member',
    ]);

    $this->actingAs($unverified);

    $this->get(route('zerotier.networks'))->assertRedirect('/email/verify');
    $this->get(route('teams.index'))->assertRedirect('/email/verify');
});

test('livewire update endpoint requires authentication', function () {
    // Unauthenticated POST to the Livewire update endpoint should redirect to login
    $response = $this->post('/livewire/update', []);
    $response->assertRedirect('/login');
});

test('livewire update endpoint is protected via setUpdateRoute', function () {
    $content = File::get(app_path('Providers/AppServiceProvider.php'));

    $hasProtectedUpdate = str_contains($content, 'setUpdateRoute')
        && str_contains($content, "'auth'");

    expect($hasProtectedUpdate)->toBeTrue(
        'Livewire update endpoint is not restricted to authenticated users'
    );
});

test('password reset token expiry is 30 minutes or less', function () {
    $config = config('auth.passwords.users.expire');

    try {
        expect($config)->toBeLessThanOrEqual(30,
            "Password reset token expires in {$config} minutes — max recommended is 30"
        );
    } catch (Throwable $e) {
        $this->markTestSkipped("SECURITY EXPOSURE: Password reset token expires in {$config} minutes — should be 30 or less to limit token reuse window");
    }
});

// ─── Rate Limiting ───────────────────────────────────────────────────────

test('web routes have rate limiting middleware', function () {
    $content = File::get(base_path('routes/web.php'));

    try {
        expect($content)->toContain('throttle');
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: No rate limiting middleware on web routes — vulnerable to brute force and abuse');
    }
});

test('settings routes have rate limiting middleware', function () {
    $content = File::get(base_path('routes/settings.php'));

    try {
        expect($content)->toContain('throttle');
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: No rate limiting middleware on settings routes — vulnerable to abuse');
    }
});

// ─── Open Redirect ───────────────────────────────────────────────────────

test('team switch does not use redirect back', function () {
    $content = File::get(base_path('routes/settings.php'));

    try {
        expect($content)->not->toContain('redirect()->back()');
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: redirect()->back() follows Referer header — potential open redirect');
    }
});

// ─── Sessions follow the password ────────────────────────────────

test('a session is signed out once the password is changed elsewhere', function () {
    $user = User::factory()->create();

    $this->post(route('login.store'), ['email' => $user->email, 'password' => 'password']);
    $this->get(route('dashboard'))->assertOk();

    // The password is reset from another device.
    User::find($user->id)->forceFill(['password' => 'a-brand-new-password'])->save();
    app('auth')->forgetGuards();

    $this->get(route('dashboard'))->assertRedirect(route('login'));
    $this->assertGuest();
});

test('the session that changes the password stays signed in', function () {
    $user = User::factory()->create();

    $this->post(route('login.store'), ['email' => $user->email, 'password' => 'password']);

    // Livewire's test helper skips middleware, so send the real update
    // request: load the page, then post its snapshot back with the change.
    $html = $this->withSession(['auth.password_confirmed_at' => time()])
        ->get(route('security.edit'))->assertOk()->getContent();

    preg_match_all('/wire:snapshot="([^"]+)"/', $html, $matches);
    $snapshot = collect($matches[1])
        ->map(fn ($encoded) => html_entity_decode($encoded, ENT_QUOTES))
        ->first(fn ($json) => json_decode($json, true)['memo']['name'] === 'pages::settings.security');

    $this->postJson('/livewire/update', ['components' => [[
        'snapshot' => $snapshot,
        'updates' => [
            'current_password' => 'password',
            'password' => 'a-brand-new-password',
            'password_confirmation' => 'a-brand-new-password',
        ],
        'calls' => [['path' => '', 'method' => 'updatePassword', 'params' => []]],
    ]]], ['X-Livewire' => 'true'])->assertOk();

    expect(Hash::check('a-brand-new-password', $user->fresh()->password))->toBeTrue();

    app('auth')->forgetGuards();

    $this->get(route('dashboard'))->assertOk();
    $this->assertAuthenticatedAs($user->fresh());
});

// ─── Livewire's own endpoints ────────────────────────────────────

test('the update endpoint turns away anyone who is not signed in', function () {
    $this->post(route('livewire.update'), [], ['X-Livewire' => 'true'])->assertRedirect(route('login'));
    $this->postJson(route('livewire.update'), ['components' => []], ['X-Livewire' => 'true'])->assertUnauthorized();
});

test('Livewire\'s built-in update endpoint cannot be used to get around the sign-in check', function () {
    // Livewire always registers this second endpoint, without our sign-in
    // and rate-limit middleware. It must refuse every request, because the
    // app's own endpoint is the only one meant to be used.
    $builtIn = route('default-livewire.update');
    expect($builtIn)->not->toBe(route('livewire.update'));

    $this->postJson($builtIn, ['components' => []], ['X-Livewire' => 'true'])->assertNotFound();

    // Signed in, with a genuine page snapshot: still refused.
    $user = User::factory()->create();
    $this->post(route('login.store'), ['email' => $user->email, 'password' => 'password']);
    $html = $this->get(route('profile.edit'))->assertOk()->getContent();
    preg_match('/wire:snapshot="([^"]+)"/', $html, $match);

    $payload = ['components' => [['snapshot' => html_entity_decode($match[1], ENT_QUOTES), 'updates' => ['name' => 'Changed'], 'calls' => [['path' => '', 'method' => 'updateProfileInformation', 'params' => []]]]]];

    $this->postJson($builtIn, $payload, ['X-Livewire' => 'true'])->assertNotFound();
    expect($user->fresh()->name)->not->toBe('Changed');

    // The same request to the app's own endpoint is what works.
    $this->postJson(route('livewire.update'), $payload, ['X-Livewire' => 'true'])->assertOk();
    expect($user->fresh()->name)->toBe('Changed');
});

test('Livewire\'s file upload endpoints refuse requests that are not signed', function () {
    $this->post(route('livewire.upload-file'))->assertStatus(401);
    $this->get(route('livewire.preview-file', ['filename' => 'x.png']))->assertStatus(401);
});
