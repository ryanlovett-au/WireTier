<?php

use App\Services\Node\NodeState;
use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

// A standby has no controller to read: ZeroTier is stopped there.
Schedule::command('zerotier:sync')->everyThirtySeconds()
    ->when(fn () => ! app(NodeState::class)->isStandby());

// Failover (docs/failover.md). Neither runs on a standalone node.
Schedule::command('node:watch')->everyMinute()->withoutOverlapping(5)
    ->when(fn () => ! app(NodeState::class)->isStandalone());
Schedule::command('node:replicate')->everyMinute()->withoutOverlapping(20)
    ->when(fn () => app(NodeState::class)->isPrimary());
