<?php

namespace App\Services\Node;

use Illuminate\Process\Exceptions\ProcessTimedOutException;
use Illuminate\Support\Facades\Process;
use InvalidArgumentException;

/**
 * Runs the root helper (bin/wiretier-node, installed outside the app) through
 * sudo. The helper takes one fixed command word and nothing else, so nothing
 * typed into the app ever reaches a root shell.
 */
class NodeHelper
{
    private const COMMANDS = ['status', 'peer-status', 'pair-info', 'push', 'activate', 'deactivate', 'zt-start', 'zt-stop'];

    public function installed(): bool
    {
        return is_file((string) config('wiretier.node.helper'));
    }

    /**
     * @return array the JSON object the helper printed
     *
     * @throws NodeException with the helper's own explanation
     */
    public function run(string $command, int $timeout = 60): array
    {
        if (! in_array($command, self::COMMANDS, true)) {
            throw new InvalidArgumentException("Unknown node helper command: {$command}");
        }

        try {
            $result = Process::timeout($timeout)->run(['sudo', '-n', config('wiretier.node.helper'), $command]);
        } catch (ProcessTimedOutException) {
            throw new NodeException("The node helper did not finish in time ({$command}).");
        }

        if ($result->failed()) {
            $reason = trim(preg_replace('/^wiretier-node:\s*/m', '', $result->errorOutput()));

            throw new NodeException($reason !== '' ? ucfirst($reason).'.' : "The node helper failed ({$command}).");
        }

        $reply = json_decode(trim($result->output()), true);

        if (! is_array($reply)) {
            throw new NodeException("The node helper gave an unexpected reply ({$command}).");
        }

        return $reply;
    }
}
