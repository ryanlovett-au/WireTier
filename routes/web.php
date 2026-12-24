<?php

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    if (config('wiretier.hide_welcome')) {
        return redirect(Auth::check() ? route('dashboard') : route('login'));
    }

    return view('welcome');
})->name('home');

Route::middleware(['auth', 'verified', 'team.two-factor', 'throttle:60,1'])->group(function () {
    Route::livewire('dashboard', 'pages::dashboard')->name('dashboard');

    // ZeroTier routes
    Route::livewire('zerotier/tokens', 'pages::zerotier.tokens')->name('zerotier.tokens');
    Route::livewire('zerotier/networks', 'pages::zerotier.networks')->name('zerotier.networks');
    Route::livewire('zerotier/networks/{networkId}/members/{tokenId}', 'pages::zerotier.members')->name('zerotier.members');
    Route::livewire('zerotier/peers', 'pages::zerotier.peers')->name('zerotier.peers');
});

// Failover between a primary and a standby node (docs/failover.md). System
// admins on the primary; the standby's own operator account on a standby,
// where this is the only page served. The page itself checks which applies.
Route::middleware(['auth', 'verified', 'throttle:60,1'])->group(function () {
    Route::livewire('node', 'pages::node')->name('node.console');
});

require __DIR__.'/settings.php';
