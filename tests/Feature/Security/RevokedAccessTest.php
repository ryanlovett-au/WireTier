<?php

use App\Models\AuditLog;
use App\Models\TeamUser;
use App\Models\User;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;

/*
 * Access must end when the role does, including on a page that was already
 * open: these pages re-check permission on every request, not only on load.
 */

beforeEach(function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);

    $this->alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
    $this->alphaMember = User::where('email', 'alpha-member@security-test.local')->first();
    $this->superAdmin = User::where('email', 'superadmin@security-test.local')->first();
});

test('an open audit log page stops working when the admin is removed from the team', function () {
    $page = Livewire::actingAs($this->alphaAdmin)->test('pages::settings.audit-log')->assertOk();

    TeamUser::where('user_id', $this->alphaAdmin->id)->delete();
    AuditLog::create(['team_id' => SecurityTestSeeder::ALPHA_TEAM_ID, 'action' => 'network.updated']);

    Livewire::actingAs($this->alphaAdmin->fresh());
    $page->set('filter_search', 'network')->assertForbidden();
});

test('an open audit log page stops working when the admin is demoted', function () {
    $page = Livewire::actingAs($this->alphaAdmin)->test('pages::settings.audit-log')->assertOk();

    TeamUser::where('user_id', $this->alphaAdmin->id)->update(['role' => 'viewer']);

    Livewire::actingAs($this->alphaAdmin->fresh());
    $page->call('$refresh')->assertForbidden();
});

test('an open team page stops working when the member is removed', function () {
    $page = Livewire::actingAs($this->alphaMember)
        ->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->assertOk();

    TeamUser::where('user_id', $this->alphaMember->id)->delete();

    Livewire::actingAs($this->alphaMember->fresh());
    $page->call('$refresh')->assertForbidden();
});

test('an open team page keeps working for current members', function () {
    Livewire::actingAs($this->alphaMember)
        ->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->call('$refresh')
        ->assertOk();

    Livewire::actingAs($this->alphaAdmin)
        ->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID])
        ->call('$refresh')
        ->assertOk()
        ->assertSee('alpha-member@security-test.local');
});

test('an open peers page stops querying the controller once admin rights are removed', function () {
    Http::fake(['*' => Http::response([], 200)]);
    $page = Livewire::actingAs($this->superAdmin)->test('pages::zerotier.peers')->assertOk();
    $requestsBefore = Http::recorded()->count();

    TeamUser::where('user_id', $this->superAdmin->id)->delete();

    Livewire::actingAs($this->superAdmin->fresh());
    $page->call('syncAndReload')->assertForbidden();

    expect(Http::recorded()->count())->toBe($requestsBefore);
});

test('an open controllers page stops revealing hosts once admin rights are removed', function () {
    $page = Livewire::actingAs($this->superAdmin)->test('pages::zerotier.tokens')->assertOk();

    TeamUser::where('user_id', $this->superAdmin->id)->delete();

    Livewire::actingAs($this->superAdmin->fresh());
    $page->call('editTokenModal', SecurityTestSeeder::ALPHA_TOKEN_ID)->assertForbidden();
});
