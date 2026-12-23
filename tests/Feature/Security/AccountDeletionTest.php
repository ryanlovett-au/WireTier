<?php

use App\Models\AuditLog;
use App\Models\Team;
use App\Models\TeamUser;
use App\Models\User;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Support\Facades\DB;
use Livewire\Livewire;

beforeEach(function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);

    $this->alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
    $this->alphaMember = User::where('email', 'alpha-member@security-test.local')->first();
});

test('deleting an account removes its team memberships', function () {
    Livewire::actingAs($this->alphaMember)->test('pages::settings.delete-user-modal')
        ->set('password', 'password')
        ->call('deleteUser')
        ->assertHasNoErrors();

    expect(User::find($this->alphaMember->id))->toBeNull();
    expect(TeamUser::where('user_id', $this->alphaMember->id)->exists())->toBeFalse();
});

test('the team page still loads after a member deletes their account', function () {
    $before = Team::find(SecurityTestSeeder::ALPHA_TEAM_ID)->countUsers();

    $this->alphaMember->delete();

    Livewire::actingAs($this->alphaAdmin)
        ->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->assertOk()
        ->assertDontSee('alpha-member@security-test.local');

    expect(Team::find(SecurityTestSeeder::ALPHA_TEAM_ID)->countUsers())->toBe($before - 1);
});

test('the team audit log records a member leaving by deleting their account', function () {
    $this->alphaMember->delete();

    $entry = AuditLog::where('action', 'team.member_left')->where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->first();

    expect($entry)->not->toBeNull();
    expect($entry->details['reason'])->toBe('account_deleted');
    expect($entry->details['email'])->toBe('alpha-member@security-test.local');
});

test('the team page tolerates a membership left behind by an older deletion', function () {
    // Remove the account without model events, as older versions effectively did.
    DB::table('users')->where('id', $this->alphaMember->id)->delete();
    expect(TeamUser::where('user_id', $this->alphaMember->id)->exists())->toBeTrue();

    Livewire::actingAs($this->alphaAdmin)
        ->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->assertOk();
});

test('the cleanup migration removes memberships of accounts that are gone', function () {
    DB::table('users')->where('id', $this->alphaMember->id)->delete();
    $kept = TeamUser::where('user_id', $this->alphaAdmin->id)->count();

    (require database_path('migrations/2026_12_23_000001_remove_memberships_of_deleted_users.php'))->up();

    expect(TeamUser::where('user_id', $this->alphaMember->id)->exists())->toBeFalse();
    expect(TeamUser::where('user_id', $this->alphaAdmin->id)->count())->toBe($kept);
});
