<?php

namespace App\Console\Commands;

use App\Services\Node\NodeException;
use App\Services\Node\NodeManager;
use Illuminate\Console\Command;
use Throwable;

class NodePromote extends Command
{
    protected $signature = 'node:promote
        {--requested-by-peer : The other node is handing over; answer it in JSON}';

    protected $description = 'Make this standby node the primary';

    public function handle(NodeManager $nodes): int
    {
        $handover = (bool) $this->option('requested-by-peer');

        try {
            $nodes->promote(by: $handover ? 'the other node (switchover)' : 'console', handover: $handover);
        } catch (Throwable $e) {
            if (! $e instanceof NodeException) {
                report($e);
            }

            $reason = $e instanceof NodeException ? $e->describe() : 'An unexpected error occurred; see the log on that node.';

            // The last line of output is the answer the root helper passes on.
            $handover
                ? $this->line(json_encode(['promoted' => false, 'reason' => mb_strimwidth($reason, 0, 300, '...')]))
                : $this->error($reason);

            return self::FAILURE;
        }

        $handover
            ? $this->line(json_encode(['promoted' => true]))
            : $this->info('This node is now the primary.');

        return self::SUCCESS;
    }
}
