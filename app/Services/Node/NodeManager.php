<?php

namespace App\Services\Node;

use App\Mail\StandbySignInFailures;
use App\Mail\ZerotierVersionMismatch;
use App\Models\AuditLog;
use App\Models\TeamUser;
use App\Models\User;
use App\Providers\NodeServiceProvider;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Sleep;
use Throwable;

/**
 * Primary/standby failover: keeping the standby's copy current, and moving
 * the primary role from one node to the other.
 *
 * Both nodes hold the same ZeroTier controller identity, so the one rule
 * everything here protects is that ZeroTier runs on only one of them.
 */
class NodeManager
{
    /** Stages of a switchover, kept in the state under "switch.status". */
    public const SWITCH_STARTING = 'starting';

    public const SWITCH_RUNNING = 'running';

    /** The other node is the primary. */
    public const SWITCH_DONE = 'done';

    /** It did not happen, and this node is still (or again) the primary. */
    public const SWITCH_FAILED = 'failed';

    /** This node stepped down and cannot tell whether the other one took over. */
    public const SWITCH_UNRESOLVED = 'unresolved';

    public function __construct(
        protected NodeState $state,
        protected NodeHelper $helper,
        protected DatabaseDumper $dumper,
    ) {}

    // ─── Status ──────────────────────────────────────────────────────

    /** What the root helper reports about this machine, or null if it isn't installed or fails. */
    public function localStatus(): ?array
    {
        if (! $this->helper->installed()) {
            return null;
        }

        try {
            return $this->helper->run('status', 20);
        } catch (NodeException $e) {
            return ['error' => $e->describe()];
        }
    }

    /**
     * Ask the other node what it is doing, and remember the answer.
     *
     * @return array{reachable: bool, role: ?string, name: ?string, generation: int, promoted_at: ?int, zerotier_active: bool, zerotier_version: ?string, scheduler_at: ?int, helper_version: int, signin_alert_at: ?int, signin_alert_count: int, signin_alert_ip: ?string, checked_at: int, error: ?string}
     */
    public function checkPeer(): array
    {
        $peer = ['reachable' => false, 'role' => null, 'name' => null, 'generation' => 0, 'promoted_at' => null, 'zerotier_active' => false, 'zerotier_version' => null, 'scheduler_at' => null, 'helper_version' => 0, 'signin_alert_at' => null, 'signin_alert_count' => 0, 'signin_alert_ip' => null, 'checked_at' => now()->timestamp, 'error' => null];

        try {
            $reply = $this->helper->run('peer-status', 30);
            $role = data_get($reply, 'node.role');

            $peer = array_replace($peer, [
                'reachable' => true,
                'role' => in_array($role, [NodeState::PRIMARY, NodeState::STANDBY], true) ? $role : null,
                'name' => is_string(data_get($reply, 'node.name')) ? data_get($reply, 'node.name') : null,
                'generation' => (int) data_get($reply, 'node.generation', 0),
                'promoted_at' => is_numeric(data_get($reply, 'node.promoted_at')) ? (int) data_get($reply, 'node.promoted_at') : null,
                'zerotier_active' => (bool) ($reply['zerotier_active'] ?? false),
                'zerotier_version' => NodeHelper::zerotierVersion($reply['zerotier_version'] ?? null),
                'scheduler_at' => is_numeric(data_get($reply, 'node.scheduler_at')) ? (int) data_get($reply, 'node.scheduler_at') : null,
                'helper_version' => (int) ($reply['helper_version'] ?? 0),
                'signin_alert_at' => is_numeric(data_get($reply, 'node.signin_alert_at')) ? (int) data_get($reply, 'node.signin_alert_at') : null,
                'signin_alert_count' => is_numeric(data_get($reply, 'node.signin_alert_count')) ? (int) data_get($reply, 'node.signin_alert_count') : 0,
                'signin_alert_ip' => filter_var(data_get($reply, 'node.signin_alert_ip'), FILTER_VALIDATE_IP) ?: null,
            ]);
        } catch (NodeException $e) {
            $peer['error'] = $e->describe();
        }

        if (! $this->state->isStandalone()) {
            $this->state->put(['peer' => $peer]);
        }

        return $peer;
    }

    /**
     * The copy most recently received from the other node, if any.
     *
     * "usable" is false for a copy that arrived before this node last gave up
     * the primary role: this node's own data is newer than that copy.
     *
     * @return ?array{received_at: int, generation: int, name: ?string, has_dump: bool, usable: bool}
     */
    public function snapshot(): ?array
    {
        $meta = json_decode((string) @file_get_contents($this->state->path('inbox/meta.json')), true);
        $receivedAt = (int) trim((string) @file_get_contents($this->state->path('inbox/received_at')));

        if (! is_array($meta) || $receivedAt === 0) {
            return null;
        }

        return [
            'received_at' => $receivedAt,
            'generation' => (int) ($meta['generation'] ?? 0),
            'name' => is_string($meta['name'] ?? null) ? $meta['name'] : null,
            'has_dump' => is_file($this->state->path('inbox/wiretier.sql.gz')),
            'usable' => $receivedAt > (int) $this->state->get('demoted_at', 0),
        ];
    }

    /** Whether this node can be signed in to once it is on standby. */
    public function standbyReady(): bool
    {
        $email = $this->state->get('operator_email');

        try {
            return is_string($email)
                && is_file((string) config('database.connections.standby.database'))
                && User::on('standby')->where('email', $email)->exists();
        } catch (Throwable) {
            return false;
        }
    }

    // ─── Replication (primary) ───────────────────────────────────────

    /**
     * Send the standby a fresh copy of the ZeroTier controller, with a
     * database dump whenever one is due.
     *
     * @param  bool  $forceDump  Dump the database now, whatever the schedule says.
     * @param  bool  $strict  Throw on failure (a failure is otherwise recorded and logged).
     */
    public function replicate(bool $forceDump = false, bool $strict = false): string
    {
        try {
            return $this->exclusively(fn () => $this->sendCopy($forceDump, $strict));
        } catch (NodeBusyException $e) {
            // A promotion or step-down is under way and takes its own copy.
            return 'Skipped: '.$e->describe();
        }
    }

    protected function sendCopy(bool $forceDump, bool $strict): string
    {
        if (! $this->state->refresh()->isPrimary()) {
            return 'Not the primary; nothing to send.';
        }

        if (empty($this->localStatus()['peer_host'])) {
            if ($strict) {
                throw new NodeException('No other node is configured.');
            }

            return 'No other node is configured.';
        }

        $outbox = $this->state->path('outbox/wiretier.sql.gz');
        $interval = max(1, (int) config('wiretier.node.dump_minutes')) * 60;
        $dumpDue = $forceDump || now()->timestamp - (int) $this->state->get('last_dump_at', 0) >= $interval;

        try {
            if ($dumpDue) {
                $this->dumper->dump($outbox);
                $this->state->put(['last_dump_at' => now()->timestamp]);
            }

            $reply = $this->helper->run('push', 900);

            if ($reply['included_dump'] ?? false) {
                @unlink($outbox);
            }

            $this->state->put(['last_push' => ['at' => now()->timestamp, 'ok' => true, 'error' => null], 'last_push_ok_at' => now()->timestamp]);

            return 'Copy sent to the other node.';
        } catch (NodeException $e) {
            $this->state->put(['last_push' => ['at' => now()->timestamp, 'ok' => false, 'error' => $e->describe()]]);

            if ($strict) {
                throw $e;
            }

            Log::warning('Failover copy to the standby failed: '.$e->describe());

            return 'Copy failed: '.$e->describe();
        }
    }

    // ─── Promote (standby becomes primary) ───────────────────────────

    /**
     * Make this standby the primary: bring in the latest copy, start
     * ZeroTier and switch the app back to its main database.
     *
     * @param  bool  $peerConfirmedDown  A person has confirmed the other node is not running.
     * @param  ?string  $by  Who asked, for the audit log.
     * @param  bool  $handover  The other node has stepped down and is waiting for the answer.
     *
     * @throws PeerUnreachableException when the other node can't be reached and nobody has vouched for it
     * @throws NodeException when promotion is refused or a step fails (the node stays on standby)
     */
    public function promote(bool $peerConfirmedDown = false, ?string $by = null, bool $handover = false): void
    {
        try {
            $this->exclusively(fn () => $this->becomePrimary($peerConfirmedDown, $by, $handover), wait: true);
        } catch (NodeException $e) {
            // The person is told on the page; the log keeps the reason too.
            Log::warning('Promotion to primary did not go ahead: '.$e->describe());

            throw $e;
        }
    }

    protected function becomePrimary(bool $peerConfirmedDown, ?string $by, bool $handover = false): void
    {
        if (! $this->state->refresh()->isStandby()) {
            throw new NodeException('Only a standby node can be promoted.');
        }

        $snapshot = $this->snapshot();
        $useSnapshot = (bool) ($snapshot['usable'] ?? false);
        $wasPrimary = (int) $this->state->get('demoted_at', 0) > 0;

        if (! $useSnapshot && ! $wasPrimary) {
            throw new NodeException('No copy has arrived from the primary yet, so there is nothing to promote.');
        }

        if ($useSnapshot && ! $snapshot['has_dump']) {
            throw new NodeException('The copy received so far has no database dump yet. Wait for the next one and try again.');
        }

        $peer = $this->checkPeer();

        if ($peer['reachable']) {
            // Reachable and running: never promote over it, confirmed or not.
            if ($peer['zerotier_active'] || $peer['role'] === NodeState::PRIMARY) {
                throw new NodeException('The other node is still running as primary. Switch it to standby first, then promote this one.');
            }
        } elseif (! $peerConfirmedDown) {
            throw new PeerUnreachableException('The other node cannot be reached, so this node cannot tell whether it is still running.');
        }

        if ($useSnapshot) {
            $this->dumper->import($this->state->path('inbox/wiretier.sql.gz'));
            Artisan::call('migrate', ['--database' => NodeServiceProvider::primaryConnection(), '--force' => true]);

            // The import can take a while. If the other node was put back in
            // service meanwhile, starting ZeroTier here would run two copies.
            if ($handover) {
                $peer = $this->checkPeer();

                if (! $peer['reachable'] || $peer['zerotier_active'] || $peer['role'] !== NodeState::STANDBY) {
                    throw new NodeException('The other node could no longer be confirmed as stopped, so ZeroTier was not started.');
                }
            }

            $this->helper->run('activate', 180);
        } else {
            // Nothing newer than this node's own data exists: it was the
            // primary, stepped down, and the other node never took over.
            $this->helper->run('zt-start', 60);
        }

        $generation = max($this->state->generation(), (int) ($snapshot['generation'] ?? 0), $peer['generation']) + 1;

        $this->state->put([
            'role' => NodeState::PRIMARY,
            'generation' => $generation,
            'promoted_at' => now()->timestamp,
            'fenced' => null,
            'last_push' => null,
            'last_push_ok_at' => null,
            'last_dump_at' => 0,
            'switch' => null,
        ]);

        // Still on the standby's settings here, which is where a queue
        // worker started on standby looks for its restart signal.
        $this->restartWorkers();
        NodeServiceProvider::usePrimaryConfig();

        $this->audit('node.promoted', [
            'by' => $by,
            'generation' => $generation,
            'other_node_reachable' => $peer['reachable'],
            'confirmed_down_by_operator' => ! $peer['reachable'],
            'copy_received_at' => $useSnapshot ? $snapshot['received_at'] : null,
        ]);

        Log::warning("This node was promoted to primary (generation {$generation}).");
    }

    // ─── Demote (primary becomes standby) ────────────────────────────

    /**
     * Step this primary down: stop ZeroTier, send the other node a final
     * copy and switch the app to its standby database.
     *
     * @param  bool  $withoutFinalCopy  Step down even if the final copy can't be delivered.
     *
     * @throws FinalCopyFailedException when the other node can't be sent the final copy (ZeroTier is started again)
     * @throws NodeException when another step fails
     */
    public function demote(bool $withoutFinalCopy = false, ?string $by = null): void
    {
        try {
            $this->exclusively(fn () => $this->becomeStandby($withoutFinalCopy, $by), wait: true);
        } catch (NodeException $e) {
            Log::warning('Switching to standby did not go ahead: '.$e->describe());

            throw $e;
        }
    }

    protected function becomeStandby(bool $withoutFinalCopy, ?string $by, ?string $userId = null): void
    {
        $userId ??= auth()->id();

        if (! $this->state->refresh()->isPrimary()) {
            throw new NodeException('Only the primary node can be switched to standby.');
        }

        if (! $this->standbyReady()) {
            throw new NodeException('This node has no standby sign-in yet. Run the install command on it again, then retry.');
        }

        $this->helper->run('zt-stop', 60);

        // Recorded before the final dump is taken, so the entry travels to
        // the other node with it and survives there after the switchover.
        $this->audit('node.demoted', ['by' => $by, 'generation' => $this->state->generation(), 'without_final_copy' => $withoutFinalCopy], $userId);

        try {
            // ZeroTier is stopped, so this copy is complete: nothing can
            // change on the controller after it is taken.
            $this->sendCopy(forceDump: true, strict: true);
        } catch (Throwable $e) {
            // Whatever went wrong, ZeroTier must not be left stopped on a
            // node that is still the primary.
            $reason = $e instanceof NodeException ? $e->describe() : 'An unexpected error occurred while taking the final copy.';

            if (! $e instanceof NodeException) {
                report($e);
            }

            if (! $withoutFinalCopy || ! $e instanceof NodeException) {
                $this->helper->run('zt-start', 60);
                $this->audit('node.demote_aborted', ['by' => $by, 'reason' => $reason], $userId);

                throw new FinalCopyFailedException('The final copy could not be sent to the other node, so nothing was changed. '.$reason);
            }
        }

        $this->helper->run('deactivate', 60);

        $this->state->put(['role' => NodeState::STANDBY, 'demoted_at' => now()->timestamp, 'fenced' => null]);
        $this->restartWorkers();

        Log::warning('This node was switched to standby.');
    }

    // ─── Switchover (primary hands over to the standby) ──────────────

    /**
     * Why the other node is not fit to take over right now, as last checked.
     * An empty list means the switchover may go ahead.
     *
     * @return list<string>
     */
    public function switchBlockers(?array $local, ?array $peer): array
    {
        if ($local === null || isset($local['error'])) {
            return ['The root helper on this node is not responding.'];
        }

        if (! ($peer['reachable'] ?? false)) {
            return ['The other node cannot be reached.'];
        }

        if ($peer['role'] !== NodeState::STANDBY) {
            return ['The other node is not set up as a standby.'];
        }

        $blockers = [];

        if ($peer['zerotier_active']) {
            $blockers[] = 'ZeroTier is running on the other node, which should not be the case on a standby.';
        }

        if (NodeHelper::outdated($local)) {
            $blockers[] = 'The root helper on this node is out of date.';
        }

        if (($peer['helper_version'] ?? 0) < NodeHelper::VERSION) {
            $blockers[] = 'The root helper on the other node is out of date.';
        }

        if (! NodeState::schedulerSeenBy($peer['scheduler_at'] ?? null, (int) $peer['checked_at'])) {
            $blockers[] = 'The scheduler is not running on the other node.';
        }

        $mine = NodeHelper::zerotierVersion($local['zerotier_version'] ?? null);
        $theirs = $peer['zerotier_version'] ?? null;

        if ($mine === null || $theirs === null) {
            $blockers[] = 'The ZeroTier version of both nodes could not be read.';
        } elseif ($mine !== $theirs) {
            $blockers[] = "The nodes run different ZeroTier versions ({$mine} here, {$theirs} there).";
        }

        return $blockers;
    }

    /** Start a switchover in its own process; follow it with awaitSwitchOver(). */
    public function requestSwitchOver(string $by, ?string $userId = null): void
    {
        if (! $this->state->refresh()->isPrimary()) {
            throw new NodeException('Only the primary node can hand over.');
        }

        if (in_array($this->state->get('switch.status'), [self::SWITCH_STARTING, self::SWITCH_RUNNING], true) && $this->busy()) {
            throw new NodeBusyException('A switchover is already under way.');
        }

        $this->recordSwitch(self::SWITCH_STARTING, 'The switchover is starting.', $by, $userId);

        try {
            app(SwitchOverLauncher::class)->start();
        } catch (Throwable $e) {
            $this->state->put(['switch' => null]);

            throw $e instanceof NodeException ? $e : new NodeException('The switchover could not be started. Nothing was changed.');
        }
    }

    /**
     * Wait for a requested switchover to finish.
     *
     * One that has not begun in that time is withdrawn, so it can't surprise
     * anyone later. One that has begun is never interrupted.
     *
     * @return array{status: string, message: string}
     */
    public function awaitSwitchOver(int $seconds = 45): array
    {
        for ($waited = 0; $waited < $seconds; $waited++) {
            $switch = $this->state->refresh()->get('switch') ?? [];

            if (! in_array($switch['status'] ?? null, [self::SWITCH_STARTING, self::SWITCH_RUNNING], true)) {
                break;
            }

            Sleep::for(1)->second();
        }

        $switch = $this->state->refresh()->get('switch') ?? [];

        if (($switch['status'] ?? null) === self::SWITCH_STARTING) {
            return $this->recordSwitch(self::SWITCH_FAILED, 'The switchover did not start in time, probably because a copy was still being sent. Nothing was changed. Try again in a moment.');
        }

        return [
            'status' => $switch['status'] ?? self::SWITCH_FAILED,
            'message' => $switch['message'] ?? 'The outcome of the switchover was not recorded. Check both nodes.',
        ];
    }

    /**
     * Hand the primary role to the other node: step down with a final copy,
     * have the other node promote itself, and take the role back if it says
     * it could not.
     *
     * @return array{status: string, message: string}
     */
    public function switchOver(bool $fromPage = false): array
    {
        try {
            return $this->exclusively(fn () => $this->handOver($fromPage), wait: true);
        } catch (NodeBusyException $e) {
            return $this->recordSwitch(self::SWITCH_FAILED, $e->describe().' Nothing was changed.');
        } catch (Throwable $e) {
            report($e);

            if ($this->state->refresh()->isPrimary()) {
                $this->startAgain();
            }

            return $this->recordSwitch(
                $this->state->isPrimary() ? self::SWITCH_FAILED : self::SWITCH_UNRESOLVED,
                'The switchover stopped with an unexpected error; see the log. Check both nodes now.',
            );
        }
    }

    protected function handOver(bool $fromPage): array
    {
        $request = $this->state->refresh()->get('switch') ?? [];

        if (! $this->state->isPrimary()) {
            return ['status' => self::SWITCH_FAILED, 'message' => 'Only the primary node can hand over.'];
        }

        // Withdrawn while this process was waiting for its turn.
        if ($fromPage && ($request['status'] ?? null) !== self::SWITCH_STARTING) {
            return ['status' => self::SWITCH_FAILED, 'message' => 'The request was withdrawn. Nothing was changed.'];
        }

        $by = $fromPage ? ($request['by'] ?? null) : 'console';
        $userId = $fromPage ? ($request['user_id'] ?? null) : null;

        $this->recordSwitch(self::SWITCH_RUNNING, 'The switchover is under way.', $by, $userId);

        $local = $this->localStatus();
        $peer = $this->checkPeer();
        $name = $peer['name'] ?? $local['peer_host'] ?? 'The other node';

        if ($blockers = $this->switchBlockers($local, $peer)) {
            return $this->recordSwitch(self::SWITCH_FAILED, implode(' ', $blockers).' Nothing was changed.');
        }

        try {
            $this->becomeStandby(false, $by, $userId);
        } catch (FinalCopyFailedException $e) {
            return $this->recordSwitch(self::SWITCH_FAILED, $e->describe());
        } catch (NodeException $e) {
            // Still the primary, so ZeroTier must be running here.
            $this->startAgain();

            return $this->recordSwitch(self::SWITCH_FAILED, 'This node could not step down, so it is still the primary. '.$e->describe());
        }

        // From here no controller runs until one of the nodes starts one.
        try {
            $reply = $this->helper->run('peer-promote', 900);
        } catch (NodeException $e) {
            $reply = [];
            Log::warning('No answer from the other node during the switchover: '.$e->describe());
        }

        if (($reply['promoted'] ?? null) === true) {
            Log::warning("Switched over: {$name} is now the primary.");

            return $this->recordSwitch(self::SWITCH_DONE, "{$name} is now the primary. This node is on standby.");
        }

        if (($reply['promoted'] ?? null) === false) {
            return $this->takeBack($name, is_string($reply['reason'] ?? null) ? $reply['reason'] : 'It gave no reason.', $by);
        }

        // No answer is not a "no": the other node may still be working on
        // it. Watch for it to come up, but never start ZeroTier on a guess.
        for ($attempt = 0; $attempt < 12; $attempt++) {
            if ($this->hasTakenOver($this->checkPeer())) {
                return $this->recordSwitch(self::SWITCH_DONE, "{$name} is now the primary. This node is on standby.");
            }

            Sleep::for(5)->seconds();
        }

        Log::critical("Switchover unresolved: {$name} did not confirm that it took over, and this node has stepped down.");

        return $this->recordSwitch(self::SWITCH_UNRESOLVED, "{$name} did not confirm that it took over, so this node stayed on standby. Check {$name} now. If it is not running as the primary, promote either node.");
    }

    /**
     * The other node said it did not take over. Resume here, but only after
     * confirming that ZeroTier is not running there.
     */
    protected function takeBack(string $name, string $reason, ?string $by): array
    {
        Log::warning("{$name} could not take over: {$reason}");

        for ($attempt = 0; $attempt < 3; $attempt++) {
            if ($attempt > 0) {
                Sleep::for(5)->seconds();
            }

            if ($this->hasTakenOver($this->checkPeer())) {
                return $this->recordSwitch(self::SWITCH_DONE, "{$name} is now the primary. This node is on standby.");
            }

            try {
                // Makes its own check that the other node is stopped.
                $this->becomePrimary(false, $by);
                $this->audit('node.switch_failed', ['by' => $by, 'reason' => $reason]);

                return $this->recordSwitch(self::SWITCH_FAILED, "{$name} could not take over, so this node is the primary again. {$reason}");
            } catch (NodeException $e) {
                $problem = $e->describe();
            }
        }

        Log::critical("Switchover unresolved: {$name} could not take over and this node could not resume. {$problem}");

        return $this->recordSwitch(self::SWITCH_UNRESOLVED, "{$name} could not take over ({$reason}) and this node could not resume ({$problem}) Check both nodes now and promote one of them.");
    }

    protected function hasTakenOver(array $peer): bool
    {
        return $peer['reachable'] && $peer['role'] === NodeState::PRIMARY && $peer['zerotier_active'];
    }

    /** Start ZeroTier on a node that is still the primary; the watchdog retries every minute if this fails. */
    protected function startAgain(): void
    {
        try {
            $this->helper->run('zt-start', 60);
        } catch (NodeException $e) {
            Log::critical('ZeroTier could not be started again on the primary: '.$e->describe());
        }
    }

    /** @return array{status: string, message: string} */
    protected function recordSwitch(string $status, string $message, ?string $by = null, ?string $userId = null): array
    {
        $this->state->put(['switch' => [
            'status' => $status,
            'message' => $message,
            'at' => now()->timestamp,
            'by' => $by,
            'user_id' => $userId,
        ]]);

        return ['status' => $status, 'message' => $message];
    }

    // ─── Watchdog (every minute) ─────────────────────────────────────

    /**
     * Keep this node in line with its role: start ZeroTier on a primary that
     * has just booted, keep it stopped on a standby, and step down if the
     * other node has been promoted since this one last heard from it.
     */
    public function watch(): string
    {
        if ($this->state->isStandalone()) {
            return 'Failover is not set up on this node.';
        }

        try {
            return $this->exclusively(fn () => $this->enforceRole());
        } catch (NodeBusyException $e) {
            // Never start or stop ZeroTier in the middle of a role change.
            return 'Skipped: '.$e->describe();
        }
    }

    protected function enforceRole(): string
    {
        $this->state->refresh();

        $local = $this->localStatus();

        if ($local === null || isset($local['error'])) {
            return 'The node helper is unavailable: '.($local['error'] ?? 'not installed');
        }

        $peer = empty($local['peer_host']) ? null : $this->checkPeer();

        $this->compareZerotierVersions($local, $peer);
        $this->reportStandbySignIns($peer);

        if ($this->state->isStandby()) {
            if ($local['zerotier_active'] ?? false) {
                $this->helper->run('zt-stop', 60);
                Log::warning('ZeroTier was running on the standby node and has been stopped.');

                return 'Stopped ZeroTier: this node is on standby.';
            }

            return 'Standby; ZeroTier is stopped.';
        }

        if ($peer !== null && $this->outranks($peer)) {
            return $this->fence($peer);
        }

        if (! ($local['zerotier_active'] ?? false)) {
            if ($peer !== null && $peer['reachable'] && $peer['zerotier_active']) {
                Log::critical('ZeroTier is stopped here but running on the other node, which does not claim to be primary. Not starting it; check both nodes.');

                return 'ZeroTier is running on the other node; not starting it here.';
            }

            $this->helper->run('zt-start', 60);
            Log::warning('ZeroTier was not running on the primary node and has been started.');

            return 'Started ZeroTier.';
        }

        return 'Primary; ZeroTier is running.';
    }

    /**
     * Both nodes must run the same ZeroTier version: the standby takes over
     * the primary's controller files as they are. When the versions differ,
     * the primary emails the system admins, once for each mismatch found.
     * (The standby cannot: it has no user accounts and no mail queue.)
     *
     * Never fails the role check it runs inside.
     */
    protected function compareZerotierVersions(array $local, ?array $peer): void
    {
        try {
            $mine = NodeHelper::zerotierVersion($local['zerotier_version'] ?? null);
            $theirs = ($peer['reachable'] ?? false) ? ($peer['zerotier_version'] ?? null) : null;

            // Unknown on either side (unreachable, or a helper too old to
            // report it): nothing can be concluded, so nothing changes.
            if ($mine === null || $theirs === null) {
                return;
            }

            if ($mine === $theirs) {
                if ($this->state->get('version_alert') !== null) {
                    $this->state->put(['version_alert' => null]);
                }

                return;
            }

            $mismatch = $mine.'|'.$theirs;

            if (! $this->state->isPrimary() || $this->state->get('version_alert') === $mismatch) {
                return;
            }

            Log::warning("ZeroTier versions differ between the nodes: {$mine} here, {$theirs} on the other node.");

            $recipients = $this->systemAdminEmails();

            foreach ($recipients as $email) {
                Mail::to($email)->queue(new ZerotierVersionMismatch(
                    (string) $this->state->get('name', 'This node'),
                    $mine,
                    (string) ($peer['name'] ?? $local['peer_host'] ?? 'The other node'),
                    $theirs,
                ));
            }

            if ($recipients === []) {
                Log::warning('No system admin could be emailed about the ZeroTier version mismatch (no admin team, or no verified admins).');
            }

            $this->state->put(['version_alert' => $mismatch]);
        } catch (Throwable $e) {
            Log::error('Checking the ZeroTier versions of the two nodes failed: '.$e->getMessage());
        }
    }

    /**
     * Tell the system admins about repeated wrong sign-in attempts on the
     * standby. Its sign-in can promote it, and nobody normally uses it.
     * Never fails the role check it runs inside.
     */
    protected function reportStandbySignIns(?array $peer): void
    {
        try {
            $alert = ($peer['reachable'] ?? false) && $peer['role'] === NodeState::STANDBY ? $peer['signin_alert_at'] : null;

            if ($alert === null || ! $this->state->isPrimary() || $this->state->get('signin_alert_reported') === $alert) {
                return;
            }

            $name = (string) ($peer['name'] ?? 'The standby node');

            Log::warning("{$peer['signin_alert_count']} wrong sign-in attempts on the standby.", ['ip' => $peer['signin_alert_ip']]);

            foreach ($this->systemAdminEmails() as $email) {
                Mail::to($email)->queue(new StandbySignInFailures($name, $peer['signin_alert_count'], $peer['signin_alert_ip'], $alert));
            }

            // Only now, so that a mail queue that is down means another try in
            // a minute, not a lost alert or a new audit entry every time.
            $this->state->put(['signin_alert_reported' => $alert]);
            $this->audit('node.standby_signin_failed', ['node' => $name, 'attempts' => $peer['signin_alert_count'], 'last_ip' => $peer['signin_alert_ip']]);
        } catch (Throwable $e) {
            Log::error('Reporting sign-in attempts on the standby failed: '.$e->getMessage());
        }
    }

    /** @return list<string> verified email addresses of everyone with a current membership of the admin team */
    protected function systemAdminEmails(): array
    {
        $adminTeam = config('wiretier.admin_team');

        if (empty($adminTeam)) {
            return [];
        }

        return User::whereIn('id', TeamUser::where('team_id', $adminTeam)->active()->select('user_id'))
            ->whereNotNull('email_verified_at')
            ->pluck('email')
            ->unique()
            ->values()
            ->all();
    }

    /** Whether the other node holds a more recent promotion than this one. */
    protected function outranks(array $peer): bool
    {
        if (! $peer['reachable'] || $peer['role'] !== NodeState::PRIMARY) {
            return false;
        }

        $mine = $this->state->generation();

        return $peer['generation'] > $mine
            || ($peer['generation'] === $mine && (int) $peer['promoted_at'] > (int) $this->state->get('promoted_at', 0));
    }

    /**
     * Both nodes think they are primary and the other was promoted later
     * (this one was out of touch when it happened). The later promotion
     * wins: stop ZeroTier here at once and go to standby, sending nothing.
     */
    protected function fence(array $peer): string
    {
        $reason = "The other node was promoted to primary (generation {$peer['generation']}) while this one was out of contact.";

        $this->helper->run('deactivate', 60);
        $this->audit('node.fenced', ['generation' => $this->state->generation(), 'other_generation' => $peer['generation']]);

        $this->state->put([
            'role' => NodeState::STANDBY,
            'demoted_at' => now()->timestamp,
            'fenced' => ['at' => now()->timestamp, 'reason' => $reason],
        ]);
        $this->restartWorkers();

        Log::critical('This node stepped down to standby. '.$reason);

        return 'Stepped down: '.$reason;
    }

    // ─── Pairing ─────────────────────────────────────────────────────

    /**
     * The command to paste on the machine that will be the standby. It holds
     * this node's address and public keys, and a check that both installs
     * share an APP_KEY; nothing in it is secret.
     */
    public function pairingCommand(string $host, int $port): string
    {
        if (! preg_match('/^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$/', $host) || $port < 1 || $port > 65535) {
            throw new NodeException('Enter the address the other node should use to reach this one over SSH.');
        }

        $info = $this->helper->run('pair-info', 20);

        $blob = base64_encode(implode("\n", [
            'V=1',
            'HOST='.$host,
            'PORT='.$port,
            'PUBKEY='.$info['sync_pubkey'],
            'HOSTKEY='.$info['host_key'],
            'KEYCHECK='.self::keyCheck(),
        ])."\n");

        return 'sudo bash '.NodeHelper::appPath('bin/wiretier-node').' pair '.$blob;
    }

    /** A fingerprint of APP_KEY: equal on both nodes only if the keys are equal. */
    public static function keyCheck(): string
    {
        return hash_hmac('sha256', 'wiretier-node-pairing', (string) config('app.key'));
    }

    // ─── Helpers ─────────────────────────────────────────────────────

    /**
     * Run one failover operation at a time on this node. The copy job, the
     * watchdog and a role change all stop and start ZeroTier or use the same
     * dump, so letting two run together corrupts both.
     *
     * @param  bool  $wait  Wait for the operation in progress (a role change does; the scheduled jobs just skip this run).
     *
     * @throws NodeBusyException when another operation holds the lock
     */
    protected function exclusively(callable $operation, bool $wait = false): mixed
    {
        if (! is_dir($this->state->directory())) {
            mkdir($this->state->directory(), 0700, true);
        }

        $lock = fopen($this->state->path('operation.lock'), 'c');
        $deadline = microtime(true) + ($wait ? max(0, (int) config('wiretier.node.lock_wait')) : 0);

        while (! flock($lock, LOCK_EX | LOCK_NB)) {
            if (microtime(true) >= $deadline) {
                fclose($lock);

                throw new NodeBusyException('Another failover operation is running on this node. Try again in a moment.');
            }

            usleep(200_000);
        }

        try {
            return $operation();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Whether a failover operation is running on this node right now. */
    public function busy(): bool
    {
        try {
            return $this->exclusively(fn () => false);
        } catch (NodeBusyException) {
            return true;
        }
    }

    /** Record a failover event in the main database's audit log; never fails the step itself. */
    protected function audit(string $action, array $details, ?string $userId = null): void
    {
        try {
            AuditLog::on(NodeServiceProvider::primaryConnection())->create([
                'user_id' => $userId,
                'action' => $action,
                'resource_type' => 'node',
                'resource_id' => $this->state->get('name'),
                'details' => $details,
                'ip_address' => request()->ip(),
            ]);
        } catch (Throwable $e) {
            Log::error("Could not record {$action} in the audit log: {$e->getMessage()}");
        }
    }

    /** Queue workers read their settings once, at start; make them start again. */
    protected function restartWorkers(): void
    {
        try {
            Artisan::call('queue:restart');
        } catch (Throwable $e) {
            Log::warning('Could not signal queue workers to restart: '.$e->getMessage());
        }
    }
}
