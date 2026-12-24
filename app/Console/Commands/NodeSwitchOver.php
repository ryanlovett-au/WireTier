<?php

namespace App\Console\Commands;

use App\Services\Node\NodeManager;
use Illuminate\Console\Command;

class NodeSwitchOver extends Command
{
    protected $signature = 'node:switch-over
        {--from-page : Carry out the switchover requested on the High Availability page}';

    protected $description = 'Hand the primary role to the other node, taking it back if that node fails';

    public function handle(NodeManager $nodes): int
    {
        $result = $nodes->switchOver(fromPage: (bool) $this->option('from-page'));

        if ($result['status'] === NodeManager::SWITCH_DONE) {
            $this->info($result['message']);

            return self::SUCCESS;
        }

        $this->error($result['message']);

        return self::FAILURE;
    }
}
