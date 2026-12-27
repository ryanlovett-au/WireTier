<?php

namespace App\Console\Commands;

use App\Models\AuditLog;
use Illuminate\Console\Command;

class PruneAuditLog extends Command
{
    protected $signature = 'audit:prune';

    protected $description = 'Delete audit log entries older than the configured number of months';

    public function handle(): int
    {
        $months = (int) config('wiretier.audit_retention_months');

        // Anything that isn't a sensible number keeps everything.
        if ($months < 1) {
            $this->info('Audit log entries are kept forever.');

            return self::SUCCESS;
        }

        $before = now()->subMonthsNoOverflow($months);
        $deleted = 0;

        // In batches, so the table is never locked for long.
        do {
            $batch = AuditLog::where('created_at', '<', $before)->limit(1000)->delete();
            $deleted += $batch;
        } while ($batch > 0);

        // The log says so itself when part of it is removed.
        if ($deleted > 0) {
            AuditLog::create([
                'action' => 'audit.pruned',
                'details' => ['entries' => $deleted, 'older_than' => $before->toDateString(), 'months_kept' => $months],
            ]);
        }

        $this->info("Deleted {$deleted} audit log entries from before {$before->toDateString()}.");

        return self::SUCCESS;
    }
}
