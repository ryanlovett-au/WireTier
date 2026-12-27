<?php

namespace App\Services\Node;

use App\Mail\FailoverStatusChanged;
use App\Mail\StandbySignInFailures;
use Illuminate\Mail\Mailable;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Throwable;

/**
 * Emails the system admins when failover stops being ready, and again once it
 * recovers. Runs every minute on both nodes, after the role check.
 *
 * Each node watches what the other can't report: the primary watches the
 * standby and its own copies, and the standby watches the primary, which can't
 * send an email about being down.
 */
class FailoverAlerts
{
    /** How long (seconds) a problem must last before it is emailed, and stay away before it counts as solved. A reboot fits inside it. */
    private const GRACE = 300;

    /** Problems still there are emailed again after this long (seconds). */
    private const REMIND_AFTER = 86400;

    /** The status one node shows the other is limited in size, so only this many addresses are shared. */
    private const MAX_SHARED_ADDRESSES = 10;

    public function __construct(
        protected NodeState $state,
        protected NodeManager $nodes,
    ) {}

    /** Never throws: it runs after the role check, which matters more. */
    public function check(): void
    {
        try {
            // Mid switchover everything looks broken, and is about to change.
            if ($this->state->refresh()->isStandalone() || $this->nodes->busy()) {
                return;
            }

            $this->shareAddresses();
            $this->reportWrongSignIns();
            $this->compare($this->problems());
        } catch (Throwable $e) {
            Log::error('Checking for failover problems failed: '.$e->getMessage());
        }
    }

    /**
     * What is wrong right now, from this node's point of view.
     *
     * @return array<string, string> a fixed key for each problem => what to tell a person
     */
    public function problems(): array
    {
        $local = $this->nodes->localStatus();

        if ($local === null || isset($local['error'])) {
            return ['helper' => 'The root helper on this node is not responding, so failover cannot work: '.($local['error'] ?? 'it is not installed.')];
        }

        return $this->state->isPrimary() ? $this->primaryProblems($local) : $this->standbyProblems($local);
    }

    protected function primaryProblems(array $local): array
    {
        $problems = [];
        $peer = $this->state->get('peer') ?? [];

        if (! ($local['zerotier_active'] ?? false)) {
            $problems['zerotier'] = 'ZeroTier is not running on this node, the primary, and could not be started. No controller is running: nobody can join a network, be authorised or change anything.';
        }

        if (empty($local['peer_host'])) {
            return $problems;
        }

        if (! ($peer['reachable'] ?? false)) {
            // No copies can arrive either, so that is not listed separately.
            $problems['unreachable'] = 'The standby cannot be reached, so it is getting no copies.'.$this->reason($peer['error'] ?? null);

            return $problems;
        }

        if ($peer['role'] !== NodeState::STANDBY) {
            $problems['role'] = 'The other node is not on standby, so there is nothing to take over if this node fails.';

            return $problems;
        }

        if (! NodeState::schedulerSeenBy($peer['scheduler_at'] ?? null, (int) $peer['checked_at'])) {
            $problems['scheduler'] = 'The scheduler is not running on the standby. If it were promoted it would send no copies and not start ZeroTier after a reboot.';
        }

        if ($this->stale(max((int) $this->state->get('last_push_ok_at'), (int) $this->state->get('promoted_at')))) {
            $problems['copies'] = 'No copy has reached the standby in the last '.$this->staleMinutes().' minutes.'.$this->reason($this->state->get('last_push.error'));
        }

        return $problems;
    }

    protected function standbyProblems(array $local): array
    {
        $peer = $this->state->get('peer') ?? [];

        if (empty($local['peer_host'])) {
            return [];
        }

        if (! ($peer['reachable'] ?? false)) {
            return ['unreachable' => 'The primary cannot be reached from the standby. If it is down, no controller is running. Check it, make sure it is really off, then promote the standby.'.$this->reason($peer['error'] ?? null)];
        }

        if ($peer['role'] !== NodeState::PRIMARY) {
            return ['role' => 'Neither node is the primary, so no controller is running. Promote one of them.'];
        }

        if (! $peer['zerotier_active']) {
            return ['zerotier' => 'ZeroTier is not running on the primary, so no controller is running.'];
        }

        $lastCopy = max((int) ($this->nodes->snapshot()['received_at'] ?? 0), (int) $this->state->get('demoted_at'));

        return $lastCopy > 0 && $this->stale($lastCopy)
            ? ['copies' => 'No copy has arrived from the primary in the last '.$this->staleMinutes().' minutes. Promoting the standby now would lose changes made since then. Check that the scheduler is running on the primary.']
            : [];
    }

    /** Work out what is new or solved since the last run, and email it. */
    protected function compare(array $problems): void
    {
        $now = now()->timestamp;
        $role = $this->state->role();
        $alert = $this->state->get('failover_alert');

        // After a role change the old problems are no longer this node's.
        if (! is_array($alert) || ($alert['role'] ?? null) !== $role) {
            $alert = ['role' => $role, 'since' => [], 'sent' => [], 'sent_at' => 0, 'clear_since' => null];
        }

        $before = $alert;
        $alert['since'] = array_replace(array_fill_keys(array_keys($problems), $now), array_intersect_key($alert['since'], $problems));

        if ($problems === []) {
            $alert['clear_since'] ??= $now;

            if ($alert['sent'] !== [] && $now - $alert['clear_since'] >= self::GRACE) {
                $this->send([], solved: true);
                $alert['sent'] = [];
            }
        } else {
            $alert['clear_since'] = null;
            $lasting = array_filter($problems, fn ($key) => $now - $alert['since'][$key] >= self::GRACE, ARRAY_FILTER_USE_KEY);
            $new = array_diff(array_keys($lasting), $alert['sent']);

            if ($lasting !== [] && ($new !== [] || $now - $alert['sent_at'] >= self::REMIND_AFTER)) {
                $this->send(array_values($lasting));
                $alert['sent'] = array_values(array_unique([...$alert['sent'], ...array_keys($lasting)]));
                $alert['sent_at'] = $now;
            }
        }

        // Saved after sending: if that failed, the next run tries again.
        if ($alert !== $before) {
            $this->state->put(['failover_alert' => $alert]);
        }
    }

    /** @param  list<string>  $problems */
    protected function send(array $problems, bool $solved = false): void
    {
        $name = (string) $this->state->get('name', 'This node');

        $solved
            ? Log::warning('Failover is healthy again.')
            : Log::critical('Failover needs attention: '.implode(' ', $problems));

        if ($this->recipients() === []) {
            Log::warning('No system admin could be emailed about it (no verified admins known on this node).');
        }

        $this->deliver(fn () => new FailoverStatusChanged($name, $this->state->role(), $problems, $solved));
    }

    /**
     * Repeated wrong sign-in attempts on this standby (counted by
     * NodeState::recordFailedSignIn()). Its sign-in can promote it, and
     * nobody normally uses it.
     */
    protected function reportWrongSignIns(): void
    {
        $alert = (int) $this->state->get('signin_alert_at');

        if (! $this->state->isStandby() || $alert === 0 || $alert === $this->state->get('signin_alert_emailed')
            || now()->timestamp - $alert > 86400 || $this->recipients() === []) {
            return;
        }

        // A mail failure here must not stop the failover checks.
        try {
            $this->deliver(fn () => new StandbySignInFailures(
                (string) $this->state->get('name', 'The standby node'),
                (int) $this->state->get('signin_alert_count'),
                $this->state->get('signin_alert_ip'),
                $alert,
            ));
            $this->state->put(['signin_alert_emailed' => $alert]);
        } catch (Throwable) {
            // Logged already; tried again in a minute.
        }
    }

    /** @return list<string> */
    protected function recipients(): array
    {
        return $this->state->isPrimary() ? $this->nodes->systemAdminEmails() : (array) $this->state->get('alert_emails', []);
    }

    /**
     * Send to every admin. Throws only if none could be reached.
     *
     * @param  callable(): Mailable  $mail
     */
    protected function deliver(callable $mail): void
    {
        $failure = null;
        $sent = 0;

        // One at a time: a standby sends directly, and a single refused
        // address must not cost the others theirs, or repeat it every minute.
        foreach ($this->recipients() as $email) {
            try {
                Mail::to($email)->queue($mail());
                $sent++;
            } catch (Throwable $e) {
                $failure = $e;
                Log::error('An alert email could not be sent: '.$e->getMessage());
            }
        }

        if ($failure !== null && $sent === 0) {
            throw $failure;
        }
    }

    /**
     * A standby has no user accounts to look admins up in, so the primary
     * includes their addresses in the status it shows the standby, which
     * keeps the last list it saw for when the primary is gone.
     */
    protected function shareAddresses(): void
    {
        if ($this->state->isPrimary()) {
            $addresses = $this->nodes->systemAdminEmails();
        } elseif ($this->state->get('peer.reachable') && $this->state->get('peer.role') === NodeState::PRIMARY) {
            $addresses = $this->state->get('peer.alert_emails') ?? [];
        } else {
            return;
        }

        $addresses = self::usableAddresses($addresses);

        // An empty list from an older primary must not wipe a good one.
        if ($addresses !== [] && $addresses !== $this->state->get('alert_emails')) {
            $this->state->put(['alert_emails' => $addresses]);
        }
    }

    /**
     * Real addresses only, few and short enough for the status to stay within
     * the root helper's limits: 4096 bytes and no braces. A status that breaks
     * them is dropped whole, role included.
     *
     * @return list<string>
     */
    public static function usableAddresses(mixed $addresses): array
    {
        return collect(is_array($addresses) ? $addresses : [])
            ->filter(fn ($email) => is_string($email) && strlen($email) <= 120
                && filter_var($email, FILTER_VALIDATE_EMAIL) && ! preg_match('/[{}"\\\\]/', $email))
            ->unique()->take(self::MAX_SHARED_ADDRESSES)->values()->all();
    }

    protected function stale(int $timestamp): bool
    {
        return now()->timestamp - $timestamp > $this->staleMinutes() * 60;
    }

    protected function staleMinutes(): int
    {
        return max(1, (int) config('wiretier.node.stale_minutes'));
    }

    protected function reason(mixed $error): string
    {
        return is_string($error) && $error !== '' ? ' Reported: '.mb_strimwidth($error, 0, 200, '...') : '';
    }
}
