<?php

use App\Mail\TeamAddedUser;
use App\Mail\TeamInviteUser;
use App\Models\TeamInvitation;
use App\Models\User;
use Database\Seeders\SecurityTestSeeder;
use Illuminate\Support\Facades\Mail;
use Livewire\Livewire;

beforeEach(function () {
    $this->seed(SecurityTestSeeder::class);
    config(['wiretier.admin_team' => SecurityTestSeeder::ADMIN_TEAM_ID]);

    $this->alphaAdmin = User::where('email', 'alpha-admin@security-test.local')->first();
});

// ─── Team names are inert in mail ────────────────────────────────

test('a link in a team name is not a link in invitation mail', function (string $mailable) {
    $name = 'x** [Reset your password](https://evil.example/login) **';
    $mail = new $mailable($name, ['name' => 'Member']);

    $mail->assertDontSeeInHtml('href="https://evil.example/login"', false);
    $mail->assertSeeInHtml($name);
    $mail->assertSeeInText($name);
})->with([
    'invitation' => [TeamInviteUser::class],
    'added to team' => [TeamAddedUser::class],
]);

test('a team name cannot add headings or paragraphs to invitation mail', function () {
    $mail = new TeamInviteUser("Ops\n\n# Your account is suspended\n\n1. Visit evil.example", ['name' => 'Member']);
    $html = $mail->render();

    expect($html)->not->toMatch('/<h1[^>]*>\s*Your account is suspended/');
    expect($html)->not->toContain('<ol');
    $mail->assertSeeInHtml('Ops # Your account is suspended 1. Visit evil.example');
});

test('ordinary team names read normally in invitation mail', function () {
    $mail = new TeamInviteUser('Sales & Ops - EMEA (North)', ['name' => 'Member']);

    $mail->assertSeeInHtml('Sales & Ops - EMEA (North)');
    $mail->assertSeeInText('Sales & Ops - EMEA (North)');
});

// ─── Invitations are rate limited ────────────────────────────────

test('invitations are limited per sender', function () {
    Mail::fake();
    config(['wiretier.invites_per_hour' => 3]);

    $page = Livewire::actingAs($this->alphaAdmin)->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID]);

    foreach (range(1, 5) as $n) {
        $page->set('invite_team_email', "person{$n}@example.com")->call('inviteTeam');
    }

    expect(TeamInvitation::where('team_id', SecurityTestSeeder::ALPHA_TEAM_ID)->count())->toBe(3);
    Mail::assertQueuedCount(3);
});

test('the invitation limit can be turned off', function () {
    Mail::fake();
    config(['wiretier.invites_per_hour' => 0]);

    $page = Livewire::actingAs($this->alphaAdmin)->test('pages::settings.team', ['id' => SecurityTestSeeder::ALPHA_TEAM_ID]);

    foreach (range(1, 5) as $n) {
        $page->set('invite_team_email', "person{$n}@example.com")->call('inviteTeam');
    }

    Mail::assertQueuedCount(5);
});
