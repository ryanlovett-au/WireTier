<?php

use App\Services\Node\NodeState;
use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

// Proof that the scheduler runs on this node, shown on both nodes' High
// Availability pages. Without it a standby looks ready but, once promoted,
// would send no copies and not start ZeroTier after a reboot. First in this
// file, so a slow job below never delays it.
Schedule::call(fn () => app(NodeState::class)->recordSchedulerRun())
    ->name('node:heartbeat')->everyMinute()
    ->when(fn () => ! app(NodeState::class)->isStandalone());

// A standby has no controller to read: ZeroTier is stopped there.
Schedule::command('zerotier:sync')->everyThirtySeconds()
    ->when(fn () => ! app(NodeState::class)->isStandby());

// Not on a standby: its log is replaced by the primary's at promotion.
Schedule::command('audit:prune')->dailyAt('03:15')->withoutOverlapping(60)
    ->when(fn () => ! app(NodeState::class)->isStandby());

// Failover (docs/failover.md). Neither runs on a standalone node.
Schedule::command('node:watch')->everyMinute()->withoutOverlapping(5)
    ->when(fn () => ! app(NodeState::class)->isStandalone());
Schedule::command('node:replicate')->everyMinute()->withoutOverlapping(20)
    ->when(fn () => app(NodeState::class)->isPrimary());
