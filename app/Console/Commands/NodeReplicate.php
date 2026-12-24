<?php

namespace App\Console\Commands;

use App\Services\Node\NodeManager;
use Illuminate\Console\Command;

class NodeReplicate extends Command
{
    protected $signature = 'node:replicate {--dump : Include a fresh database dump now}';

    protected $description = 'Send the standby node a copy of the ZeroTier controller and database';

    public function handle(NodeManager $nodes): int
    {
        $this->info($nodes->replicate(forceDump: (bool) $this->option('dump')));

        return self::SUCCESS;
    }
}
