<?php

use App\Models\User;
use Livewire\Livewire;

test('profile page is displayed', function () {
    $this->actingAs($user = User::factory()->create());

    $this->get(route('profile.edit'))->assertOk();
});

test('profile information can be updated', function () {
    $user = User::factory()->create();

    $this->actingAs($user);

    $response = Livewire::test('pages::settings.profile')
        ->set('name', 'Test User')
        ->set('email', 'test@example.com')
        ->set('current_password', 'password')
        ->call('updateProfileInformation');

    $response->assertHasNoErrors();

    $user->refresh();

    expect($user->name)->toEqual('Test User');
    expect($user->email)->toEqual('test@example.com');
    expect($user->email_verified_at)->toBeNull();
});

test('email verification status is unchanged when email address is unchanged', function () {
    $user = User::factory()->create();

    $this->actingAs($user);

    $response = Livewire::test('pages::settings.profile')
        ->set('name', 'Test User')
        ->set('email', $user->email)
        ->call('updateProfileInformation');

    $response->assertHasNoErrors();

    expect($user->refresh()->email_verified_at)->not->toBeNull();
});

test('changing the email address requires the current password', function () {
    $user = User::factory()->create();

    Livewire::actingAs($user)->test('pages::settings.profile')
        ->set('email', 'elsewhere@example.com')
        ->call('updateProfileInformation')
        ->assertHasErrors(['current_password']);

    Livewire::actingAs($user)->test('pages::settings.profile')
        ->set('email', 'elsewhere@example.com')
        ->set('current_password', 'not-the-password')
        ->call('updateProfileInformation')
        ->assertHasErrors(['current_password']);

    expect($user->refresh()->email)->not->toBe('elsewhere@example.com');
    expect($user->email_verified_at)->not->toBeNull();
});

test('changing only the name needs no password', function () {
    $user = User::factory()->create();

    Livewire::actingAs($user)->test('pages::settings.profile')
        ->set('name', 'Renamed')
        ->call('updateProfileInformation')
        ->assertHasNoErrors();

    expect($user->refresh()->name)->toBe('Renamed');
});

test('email change password attempts are throttled', function () {
    $user = User::factory()->create();
    $page = Livewire::actingAs($user)->test('pages::settings.profile')->set('email', 'elsewhere@example.com');

    foreach (range(1, 5) as $attempt) {
        $page->set('current_password', 'wrong-'.$attempt)->call('updateProfileInformation');
    }

    // The right password is refused too while the limit is in force.
    $page->set('current_password', 'password')
        ->call('updateProfileInformation')
        ->assertHasErrors(['current_password']);

    expect($user->refresh()->email)->not->toBe('elsewhere@example.com');
});

test('user can delete their account', function () {
    $user = User::factory()->create();

    $this->actingAs($user);

    $response = Livewire::test('pages::settings.delete-user-modal')
        ->set('password', 'password')
        ->call('deleteUser');

    $response
        ->assertHasNoErrors()
        ->assertRedirect('/');

    expect($user->fresh())->toBeNull();
    expect(auth()->check())->toBeFalse();
});

test('correct password must be provided to delete account', function () {
    $user = User::factory()->create();

    $this->actingAs($user);

    $response = Livewire::test('pages::settings.delete-user-modal')
        ->set('password', 'wrong-password')
        ->call('deleteUser');

    $response->assertHasErrors(['password']);

    expect($user->fresh())->not->toBeNull();
});
