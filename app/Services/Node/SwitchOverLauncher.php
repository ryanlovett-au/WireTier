<?php

namespace App\Services\Node;

use Illuminate\Support\Facades\Process;

use function Illuminate\Support\php_binary;

/**
 * Starts a switchover as a process of its own.
 *
 * It must not run inside the web request: PHP-FPM or the web server may end a
 * request after a minute, and being cut off halfway would leave no controller
 * running and nobody to put this node back in service.
 */
class SwitchOverLauncher
{
    public function start(): void
    {
        // "setsid --fork" returns at once and detaches the command from the
        // PHP-FPM worker. Its output is discarded: the outcome is recorded in
        // the node state, where the page reads it.
        $result = Process::quietly()->timeout(15)->run([
            'setsid', '--fork', php_binary(), base_path('artisan'), 'node:switch-over', '--from-page',
        ]);

        if ($result->failed()) {
            throw new NodeException('The switchover could not be started. Nothing was changed.');
        }
    }
}
