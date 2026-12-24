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
    /** Must match VERSION in bin/wiretier-node. Raise both when the helper changes. */
    public const VERSION = 4;

    private const COMMANDS = ['status', 'peer-status', 'pair-info', 'push', 'activate', 'deactivate', 'zt-start', 'zt-stop', 'peer-promote'];

    public function installed(): bool
    {
        return is_file((string) config('wiretier.node.helper'));
    }

    /**
     * Where WireTier lives on this machine, as a path that outlasts a deploy.
     * Release-based deploys (Laravel Forge zero downtime, Envoyer, Deployer)
     * run the code from releases/N behind a "current" link, and PHP reports
     * the release folder, which is deleted a few deploys later. Commands
     * shown to an administrator must go through "current" instead.
     */
    public static function appPath(string $path = ''): string
    {
        $base = base_path();
        $releases = dirname($base);
        $current = dirname($releases).DIRECTORY_SEPARATOR.'current';

        if (basename($releases) === 'releases' && is_link($current) && is_file($current.DIRECTORY_SEPARATOR.'artisan')) {
            $base = $current;
        }

        return $path === '' ? $base : $base.DIRECTORY_SEPARATOR.ltrim($path, DIRECTORY_SEPARATOR);
    }

    /** A ZeroTier version as the helper reports it (1.16.2), or null if it is missing or not a version. */
    public static function zerotierVersion(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^\d+(\.\d+){1,3}$/', $value) ? $value : null;
    }

    /** Whether the root copy of the helper is older than the one this release ships. */
    public static function outdated(?array $status): bool
    {
        return is_array($status) && ! isset($status['error']) && (int) ($status['helper_version'] ?? 0) < self::VERSION;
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
