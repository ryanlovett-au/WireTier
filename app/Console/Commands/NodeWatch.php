<?php

namespace App\Console\Commands;

use App\Services\Node\FailoverAlerts;
use App\Services\Node\NodeException;
use App\Services\Node\NodeManager;
use Illuminate\Console\Command;

class NodeWatch extends Command
{
    protected $signature = 'node:watch';

    protected $description = 'Keep ZeroTier in line with this node\'s failover role and check on the other node';

    public function handle(NodeManager $nodes, FailoverAlerts $alerts): int
    {
        try {
            $this->info($nodes->watch());
        } catch (NodeException $e) {
            $this->error($e->describe());

            return self::FAILURE;
        } finally {
            // Also when the check failed: that may be the problem to report.
            $alerts->check();
        }

        return self::SUCCESS;
    }
}
