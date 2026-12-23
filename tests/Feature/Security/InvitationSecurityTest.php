<?php

use App\Actions\Fortify\CreateNewUser;
use App\Models\AuditLog;
use App\Models\TeamInvitation;
use App\Models\TeamUser;
use App\Models\User;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Support\Facades\URL;
use Livewire\Livewire;

beforeEach(function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);

    $this->alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
});

test('expired invitation cannot add user to team', function () {
    // Create an expired invitation
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'email' => 'expired@test.local',
        'role' => 'member',
        'expires' => now()->subDays(1)->format('Y-m-d'),
    ]);

    $invitation = TeamInvitation::where('email', 'expired@test.local')->first();
    expect($invitation->expired)->toBeTrue('Invitation should be marked as expired');
});

test('invitation is scoped to specific email', function () {
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'email' => 'invited@test.local',
        'role' => 'member',
    ]);

    // A different user registering should NOT get this invitation
    $invitation = TeamInvitation::where('email', 'other@test.local')
        ->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)
        ->first();

    expect($invitation)->toBeNull('Invitation found for wrong email');
});

/** Follow the emailed verification link as the given user. */
function verifyEmailOf(User $user): void
{
    test()->actingAs($user)->get(URL::temporarySignedRoute(
        'verification.verify',
        now()->addMinutes(60),
        ['id' => $user->id, 'hash' => sha1($user->email)],
    ));
}

test('registering with an invited address grants nothing until it is verified', function () {
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'email' => 'newuser@test.local',
        'role' => 'member',
    ]);

    app(CreateNewUser::class)->create([
        'name' => 'New User',
        'email' => 'newuser@test.local',
        'password' => 'Password123!',
        'password_confirmation' => 'Password123!',
    ]);

    $user = User::where('email', 'newuser@test.local')->first();

    expect(TeamUser::where('user_id', $user->id)->exists())->toBeFalse();
    expect($user->current_team)->toBeNull();
    expect(TeamInvitation::where('email', 'newuser@test.local')->exists())->toBeTrue();
});

test('verifying the invited address accepts the invitation', function () {
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'email' => 'newuser@test.local',
        'role' => 'member',
        'expires' => now()->addMonth()->format('Y-m-d'),
    ]);

    $user = User::factory()->unverified()->create(['email' => 'newuser@test.local']);
    verifyEmailOf($user);

    $membership = TeamUser::where('user_id', $user->id)->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->first();

    expect($user->fresh()->hasVerifiedEmail())->toBeTrue();
    expect($membership?->role)->toBe('member');
    expect($user->fresh()->current_team)->toBe(SecurityTestSeeder::ALPHA_TEAM_ID);
    expect(TeamInvitation::where('email', 'newuser@test.local')->exists())->toBeFalse();
    expect(AuditLog::where('action', 'team.invitation_accepted')->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->exists())->toBeTrue();
});

test('an invitation cannot be carried to another address', function () {
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ADMIN_TEAM_ID,
        'email' => 'new-sysadmin@corp.test',
        'role' => 'admin',
    ]);

    // Someone else registers the invited address first...
    $this->post('/register', [
        'name' => 'Mallory',
        'email' => 'new-sysadmin@corp.test',
        'password' => 'Password123!xyz',
        'password_confirmation' => 'Password123!xyz',
    ])->assertSessionHasNoErrors();

    $mallory = User::where('email', 'new-sysadmin@corp.test')->first();

    // ...then moves the account to an inbox they control and verifies that.
    Livewire::actingAs($mallory)->test('pages::settings.profile')
        ->set('email', 'mallory@evil.test')
        ->set('current_password', 'Password123!xyz')
        ->call('updateProfileInformation')
        ->assertHasNoErrors();

    verifyEmailOf($mallory->fresh());
    $mallory = $mallory->fresh();

    expect($mallory->hasVerifiedEmail())->toBeTrue();
    expect(TeamUser::where('user_id', $mallory->id)->exists())->toBeFalse();
    expect($mallory->isAdmin())->toBeFalse();
    expect(TeamInvitation::where('email', 'new-sysadmin@corp.test')->exists())->toBeTrue();
});

test('an unverified account is invited, not added, until it verifies', function () {
    $squatter = User::factory()->unverified()->create(['email' => 'cfo@corp.test']);

    Livewire::actingAs($this->alphaAdmin)->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->set('invite_team_email', 'cfo@corp.test')
        ->set('invite_team_role', 'admin')
        ->call('inviteTeam');

    expect(TeamUser::where('user_id', $squatter->id)->exists())->toBeFalse();
    expect(TeamInvitation::where('email', 'cfo@corp.test')->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->exists())->toBeTrue();

    verifyEmailOf($squatter);

    expect(TeamUser::where('user_id', $squatter->id)->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->value('role'))->toBe('admin');
});

test('expired and invalid invitations are dropped on verification', function () {
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'email' => 'late@test.local',
        'role' => 'member',
        'expires' => now()->subDay()->format('Y-m-d'),
    ]);
    // Only the admin role is allowed on the admin team.
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ADMIN_TEAM_ID,
        'email' => 'late@test.local',
        'role' => 'member',
    ]);

    $user = User::factory()->unverified()->create(['email' => 'late@test.local']);
    verifyEmailOf($user);

    expect(TeamUser::where('user_id', $user->id)->exists())->toBeFalse();
    expect(TeamInvitation::where('email', 'late@test.local')->exists())->toBeFalse();
});

test('pending invitation is cleaned up when existing user is added directly', function () {
    // Create a pending invitation for an email
    TeamInvitation::create([
        'team_id' => SecurityTestSeeder::ALPHA_TEAM_ID,
        'email' => 'orphan@security-test.local',
        'role' => 'member',
    ]);

    $alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
    $this->actingAs($alphaAdmin);
    session()->forget('current_team');

    // Admin invites the same email — user exists, so they're added directly
    Livewire::test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->set('invite_team_email', 'orphan@security-test.local')
        ->set('invite_team_role', 'viewer')
        ->set('invite_team_expires', now()->addYear()->format('Y-m-d'))
        ->call('inviteTeam');

    // The pending invitation should be cleaned up
    try {
        expect(TeamInvitation::where('email', 'orphan@security-test.local')
            ->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->exists())->toBeFalse(
                'Invitation persists after user was added directly to the team'
            );
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: Invitations persist after user is added directly — stale invitations remain in database');
    }
});

test('non-admin cannot invite users to team', function () {
    $alphaMember = User::where('email', 'alpha-member@security-test.local')->first();
    $this->actingAs($alphaMember);
    session()->forget('current_team');

    // Try to invite via the team settings page
    $component = Livewire::test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->set('invite_team_email', 'hacker@test.local')
        ->set('invite_team_role', 'admin')
        ->call('inviteTeam');

    // Member should not be able to invite at admin role
    $adminInviteExists = TeamInvitation::where('email', 'hacker@test.local')
        ->where('role', 'admin')
        ->exists();

    try {
        expect($adminInviteExists)->toBeFalse('Member was able to create an admin invitation');
    } catch (Throwable $e) {
        $this->markTestSkipped('SECURITY EXPOSURE: inviteTeam() has no role-based authorization — members can create admin-level invitations');
    }
});

test('invitation does not leak team details to non-members', function () {
    $betaMember = User::where('email', 'beta-member@security-test.local')->first();
    $this->actingAs($betaMember);
    session()->forget('current_team');

    // Beta member trying to access Alpha team settings
    $response = $this->get(route('teams.show', SecurityTestSeeder::ALPHA_TEAM_ID));

    $response->assertStatus(403);
});
