<?php

namespace App\Services\Node;

use Closure;
use RuntimeException;

/**
 * This node's failover role and status, kept in a small JSON file.
 *
 * It lives in a file, not the database, because the role decides which
 * database the app opens: the main one as primary, SQLite on standby.
 *
 *  - standalone: failover is not set up; WireTier behaves as it always has
 *  - primary:    this node runs ZeroTier and serves users
 *  - standby:    this node holds a copy and stays idle until promoted
 */
class NodeState
{
    public const STANDALONE = 'standalone';

    public const PRIMARY = 'primary';

    public const STANDBY = 'standby';

    /** Fields the other node is shown when it asks for this node's status. */
    private const PUBLIC_FIELDS = ['role', 'name', 'generation', 'promoted_at', 'scheduler_at', 'signin_alert_at', 'signin_alert_count', 'signin_alert_ip', 'alert_emails'];

    /** The scheduler runs every minute; silence for longer than this (seconds) means it has stopped. */
    private const SCHEDULER_SILENCE = 300;

    /** Wrong sign-in attempts within an hour that raise an alert. */
    private const SIGNIN_ALERT_AFTER = 3;

    protected ?array $data = null;

    public function __construct(protected string $directory) {}

    public function directory(): string
    {
        return $this->directory;
    }

    public function path(string $file = 'state.json'): string
    {
        return $this->directory.DIRECTORY_SEPARATOR.$file;
    }

    public function all(): array
    {
        return $this->data ??= $this->read();
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return data_get($this->all(), $key, $default);
    }

    public function role(): string
    {
        return $this->get('role', self::STANDALONE);
    }

    public function isStandalone(): bool
    {
        return $this->role() === self::STANDALONE;
    }

    public function isPrimary(): bool
    {
        return $this->role() === self::PRIMARY;
    }

    public function isStandby(): bool
    {
        return $this->role() === self::STANDBY;
    }

    /**
     * Counts promotions across the pair. Whichever node holds the higher
     * number was promoted most recently and wins if both claim to be primary.
     */
    public function generation(): int
    {
        return (int) $this->get('generation', 0);
    }

    /**
     * Note that the scheduler is running on this node. Called only by the
     * scheduler itself (routes/console.php), so commands run by hand never
     * make a node without one look healthy.
     */
    public function recordSchedulerRun(): void
    {
        $this->put(['scheduler_at' => now()->timestamp]);
    }

    /** Whether this node's scheduler has run recently. */
    public function schedulerRunning(): bool
    {
        return self::schedulerSeenBy($this->get('scheduler_at'), now()->timestamp);
    }

    /** Whether a scheduler last heard from at $lastRun was still running at $asOf. */
    public static function schedulerSeenBy(mixed $lastRun, int $asOf): bool
    {
        return is_numeric($lastRun) && $asOf - (int) $lastRun <= self::SCHEDULER_SILENCE;
    }

    /**
     * Note a wrong sign-in attempt on this standby. Enough of them raise an
     * alert, at most once an hour. The next minute's check emails it to the
     * system admins (FailoverAlerts), so a slow mail server can't hold up
     * the sign-in page.
     */
    public function recordFailedSignIn(?string $ip): void
    {
        $this->put(function (array $data) use ($ip) {
            $now = now()->timestamp;
            $recent = array_filter($data['signin_failures'] ?? [], fn ($at) => $at > $now - 3600);
            $recent = array_slice([...$recent, $now], -100);
            $values = ['signin_failures' => $recent];

            if (count($recent) >= self::SIGNIN_ALERT_AFTER && $now - (int) ($data['signin_alert_at'] ?? 0) >= 3600) {
                $values += ['signin_alert_at' => $now, 'signin_alert_count' => count($recent), 'signin_alert_ip' => $ip];
            }

            return $values;
        });
    }

    /** A correct sign-in starts the count again. An alert already raised still goes out. */
    public function clearFailedSignIns(): void
    {
        if ($this->get('signin_failures')) {
            $this->put(['signin_failures' => []]);
        }
    }

    /**
     * Merge values into the state and write it out.
     *
     * The file is re-read and rewritten under a lock, so two writers (say a
     * status check and a role change finishing at the same moment) can't
     * overwrite each other: only the keys passed here are changed.
     *
     * @param  array|Closure(array): array  $values  The values, or a callback that works them out from the current state under the same lock.
     */
    public function put(array|Closure $values): void
    {
        if (! is_dir($this->directory)) {
            mkdir($this->directory, 0700, true);
        }

        $lock = fopen($this->path('state.lock'), 'c');
        flock($lock, LOCK_EX);

        try {
            $data = $this->refresh()->all();
            $data = array_replace($data, $values instanceof Closure ? $values($data) : $values);

            if (! in_array($data['role'] ?? null, [self::PRIMARY, self::STANDBY], true)) {
                throw new RuntimeException('A node state needs a role of primary or standby.');
            }

            $this->write('state.json', $data, 0600);
            // What the other node may read when it checks on this one.
            $this->write('status.json', array_intersect_key($data, array_flip(self::PUBLIC_FIELDS)), 0644);

            $this->data = $data;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Forget the copy read earlier in this request. */
    public function refresh(): static
    {
        $this->data = null;

        return $this;
    }

    /**
     * A missing file means failover isn't set up. A file that can't be read
     * is an error, never "standalone": guessing would let a standby open the
     * main database and tell the load balancer it is healthy.
     */
    protected function read(): array
    {
        $path = $this->path();

        if (! file_exists($path)) {
            return [];
        }

        $data = json_decode((string) file_get_contents($path), true);

        if (! is_array($data) || ! in_array($data['role'] ?? null, [self::PRIMARY, self::STANDBY], true)) {
            throw new RuntimeException("The node state file at {$path} is unreadable.");
        }

        return $data;
    }

    /** Write via a temporary file and rename, so a reader never sees half a file. */
    protected function write(string $file, array $data, int $mode): void
    {
        $path = $this->path($file);
        $temporary = $path.'.'.bin2hex(random_bytes(4)).'.tmp';

        file_put_contents($temporary, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n", LOCK_EX);
        chmod($temporary, $mode);
        rename($temporary, $path);
    }
}
