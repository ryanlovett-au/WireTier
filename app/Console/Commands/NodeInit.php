<?php

namespace App\Console\Commands;

use App\Models\User;
use App\Services\Node\NodeManager;
use App\Services\Node\NodeState;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Str;

/**
 * The app's half of setting up a failover node. Run by bin/wiretier-node as
 * the web user; not meant to be run by hand.
 */
class NodeInit extends Command
{
    protected $signature = 'node:init
        {--role= : primary or standby}
        {--key-check= : Fingerprint of the other node\'s APP_KEY, to confirm both match}
        {--reset-operator : Issue a new password for the standby sign-in}
        {--check : Only check that setup may go ahead; change nothing}';

    protected $description = 'Record this node\'s failover role and prepare its standby sign-in';

    public function handle(NodeState $state): int
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->error('Run this as the web user, not root: files it creates must belong to the app.');

            return self::FAILURE;
        }

        $role = $this->option('role') ?: ($state->isStandalone() ? null : $state->role());

        if (! in_array($role, [NodeState::PRIMARY, NodeState::STANDBY], true)) {
            $this->error('Give --role=primary or --role=standby.');

            return self::FAILURE;
        }

        // Roles change only through promote and demote. Refusing here is
        // what stops the standby's setup command, pasted on the primary by
        // mistake, from taking the primary down.
        if (! $state->isStandalone() && $state->role() !== $role) {
            $this->error("This node is already the {$state->role()}. Change its role from the High Availability page, not by running setup again.");

            return self::FAILURE;
        }

        if ($check = $this->option('key-check')) {
            if (! hash_equals(NodeManager::keyCheck(), (string) $check)) {
                $this->error('APP_KEY on this machine differs from the primary\'s. Copy APP_KEY from the primary\'s .env into this one, run "php artisan config:clear", and run the command again.');

                return self::FAILURE;
            }
        }

        if ($this->option('check')) {
            return self::SUCCESS;
        }

        $password = $this->prepareStandbyDatabase($state);

        if ($state->isStandalone()) {
            $state->put([
                'role' => $role,
                'name' => gethostname() ?: $role,
                'generation' => $role === NodeState::PRIMARY ? 1 : 0,
                'promoted_at' => $role === NodeState::PRIMARY ? now()->timestamp : null,
                'operator_email' => $this->operatorEmail($state),
            ]);
        } else {
            // Rewrites the status file too, in case it was removed.
            $state->put(['operator_email' => $this->operatorEmail($state)]);
        }

        $this->info("This node is set up as the {$role}.");

        if ($password !== null) {
            $this->newLine();
            $this->line('Standby sign-in for THIS machine (used only while it is on standby):');
            $this->line('  Email:    '.$this->operatorEmail($state));
            $this->line('  Password: '.$password);
            $this->warn('Store this now. It is not shown again; "php artisan node:init --reset-operator" issues a new one.');
        }

        return self::SUCCESS;
    }

    protected function operatorEmail(NodeState $state): string
    {
        return (string) $state->get('operator_email', 'operator@standby.local');
    }

    /**
     * Create the SQLite database used on standby, with the one account that
     * can sign in there. Returns its password when a new one was issued.
     */
    protected function prepareStandbyDatabase(NodeState $state): ?string
    {
        $path = (string) config('database.connections.standby.database');

        if (! is_file($path)) {
            // Kept under storage, which release-based deploys share between
            // releases. A file inside the release would vanish at the next
            // deploy, taking the standby sign-in with it.
            if (! is_dir(dirname($path))) {
                mkdir(dirname($path), 0700, true);
            }

            touch($path);
            chmod($path, 0600);
        }

        Artisan::call('migrate', ['--database' => 'standby', '--force' => true]);

        $operator = User::on('standby')->where('email', $this->operatorEmail($state))->first();

        if ($operator && ! $this->option('reset-operator')) {
            return null;
        }

        $password = Str::password(28, symbols: false);

        $operator ??= (new User)->setConnection('standby');
        $operator->forceFill([
            'name' => 'Standby operator',
            'email' => $this->operatorEmail($state),
            'password' => $password,
            'email_verified_at' => now(),
            'two_factor_secret' => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at' => null,
        ])->save();

        return $password;
    }
}
