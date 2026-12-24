<?php

namespace App\Providers;

use App\Services\Node\NodeState;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\ServiceProvider;

class NodeServiceProvider extends ServiceProvider
{
    /** What a standby node runs on: nothing but its own disk. */
    private const STANDBY = [
        'database.default' => 'standby',
        'session.driver' => 'file',
        'cache.default' => 'file',
        'queue.default' => 'sync',
    ];

    /** Where the main settings are remembered while the standby ones are in force. */
    private const REMEMBERED = 'wiretier.node.primary';

    /**
     * Runs before anything opens a database connection: a standby node must
     * never read or write the main database, which holds a restored copy
     * that is only brought up to date at promotion.
     */
    public function register(): void
    {
        $this->app->singleton(NodeState::class, fn () => new NodeState(config('wiretier.node.state_path')));

        if ($this->app->make(NodeState::class)->isStandby()) {
            static::useStandbyConfig();
        } else {
            // A configuration cache built while this node was on standby
            // carries the standby settings. The role decides, not the cache.
            static::usePrimaryConfig();
        }
    }

    /**
     * Point the app at its local SQLite database and keep sessions, cache and
     * queue on this machine, so a standby depends on nothing but its own disk.
     *
     * The main settings are remembered inside the configuration itself, not
     * in memory. Every deploy runs "config:cache", and on a standby that
     * writes these standby settings into the cache; the remembered ones are
     * written with them, so the next request still knows the main database.
     */
    public static function useStandbyConfig(): void
    {
        if (! is_array(config(self::REMEMBERED))) {
            config([self::REMEMBERED => collect(self::STANDBY)->map(fn ($value, $key) => config($key))->all()]);
        }

        config(self::STANDBY);
    }

    /** Put the main settings back, if the standby ones are in force (at promotion, and on a primary booted from a cache built on standby). */
    public static function usePrimaryConfig(): void
    {
        $remembered = config(self::REMEMBERED);

        if (! is_array($remembered)) {
            return;
        }

        config($remembered);
        config([self::REMEMBERED => null]);

        DB::purge('standby');
    }

    /** The main database connection's name, whichever mode the app booted in. */
    public static function primaryConnection(): string
    {
        return config(self::REMEMBERED)['database.default'] ?? config('database.default');
    }
}
