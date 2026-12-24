<?php

namespace App\Providers;

use App\Services\Node\NodeState;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\ServiceProvider;

class NodeServiceProvider extends ServiceProvider
{
    /** The settings standby mode replaces, kept so a promotion can put them back. */
    protected static ?array $primaryConfig = null;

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
        }
    }

    /**
     * Point the app at its local SQLite database and keep sessions, cache and
     * queue on this machine, so a standby depends on nothing but its own disk.
     */
    public static function useStandbyConfig(): void
    {
        static::$primaryConfig ??= [
            'database.default' => config('database.default'),
            'session.driver' => config('session.driver'),
            'cache.default' => config('cache.default'),
            'queue.default' => config('queue.default'),
        ];

        config([
            'database.default' => 'standby',
            'session.driver' => 'file',
            'cache.default' => 'file',
            'queue.default' => 'sync',
        ]);
    }

    /** Undo useStandbyConfig() for the rest of this request (used when promoting). */
    public static function usePrimaryConfig(): void
    {
        if (static::$primaryConfig === null) {
            return;
        }

        config(static::$primaryConfig);
        static::$primaryConfig = null;

        DB::purge('standby');
    }

    /** The main database connection's name, whichever mode the app booted in. */
    public static function primaryConnection(): string
    {
        return static::$primaryConfig['database.default'] ?? config('database.default');
    }
}
