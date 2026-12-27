<?php

namespace App\Listeners;

use App\Models\AuditLog;
use App\Services\Node\NodeState;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Laravel\Fortify\Events\RecoveryCodeReplaced;
use Laravel\Fortify\Events\RecoveryCodesGenerated;
use Laravel\Fortify\Events\TwoFactorAuthenticationConfirmed;
use Laravel\Fortify\Events\TwoFactorAuthenticationDisabled;
use Laravel\Fortify\Events\TwoFactorAuthenticationFailed;

/**
 * Writes failed sign-ins and changes to an account's credentials to the audit
 * log. These entries belong to no team, so only system admins see them: a
 * team admin has no business reading who mistyped a password elsewhere.
 */
class RecordAccountSecurityEvents
{
    /** Failed sign-ins recorded per hour, from one address and in total. */
    private const MAX_PER_ADDRESS = 30;

    private const MAX_IN_TOTAL = 500;

    public function subscribe(Dispatcher $events): void
    {
        $events->listen(Failed::class, [self::class, 'loginFailed']);
        $events->listen(Login::class, [self::class, 'signedInOnStandby']);

        $events->listen(TwoFactorAuthenticationFailed::class, function ($event) {
            $this->countOnStandby();
            $this->record('auth.two_factor_failed', $event->user, byAccount: false);
        });
        $events->listen(RecoveryCodeReplaced::class, fn ($event) => $this->record('auth.recovery_code_used', $event->user));
        $events->listen(RecoveryCodesGenerated::class, fn ($event) => $this->record('auth.recovery_codes_regenerated', $event->user));
        $events->listen(TwoFactorAuthenticationConfirmed::class, fn ($event) => $this->record('auth.two_factor_enabled', $event->user));
        $events->listen(TwoFactorAuthenticationDisabled::class, function ($event) {
            // Also fired when an unfinished setup is cleared away; only
            // turning off working two-factor is worth an entry.
            if ($event->user->wasChanged('two_factor_confirmed_at')) {
                $this->record('auth.two_factor_disabled', $event->user);
            }
        });
        $events->listen(PasswordReset::class, fn ($event) => $this->record('auth.password_reset', $event->user));
    }

    public function loginFailed(Failed $event): void
    {
        $this->countOnStandby();

        $typed = (string) ($event->credentials['email'] ?? '');

        // People sometimes type their password into the email field. Only
        // something that is an email address is ever written down.
        $details = [
            'email' => filter_var($typed, FILTER_VALIDATE_EMAIL) ? mb_substr($typed, 0, 255) : '(not an email address)',
            'account_exists' => $event->user !== null,
        ];

        // Capped, so a flood of guesses can't fill the database.
        foreach (['ip:'.request()->ip() => self::MAX_PER_ADDRESS, 'all' => self::MAX_IN_TOTAL] as $source => $limit) {
            $count = RateLimiter::hit('audit-login-failed:'.$source, 3600);

            if ($count > $limit) {
                return;
            }

            if ($count === $limit) {
                $details['note'] = 'Limit reached; more may follow unrecorded for up to an hour.';
            }
        }

        $this->record('auth.login_failed', $event->user, $details, byAccount: false);
    }

    /** A standby's audit log is not part of the main one, so its sign-ins go to the log file as well. */
    public function signedInOnStandby(Login $event): void
    {
        if (app(NodeState::class)->isStandby()) {
            Log::warning('Sign-in on the standby node.', ['ip' => request()->ip()]);
            app(NodeState::class)->clearFailedSignIns();
        }
    }

    /** Wrong attempts on a standby add up to an alert (see NodeState::recordFailedSignIn()). */
    protected function countOnStandby(): void
    {
        if (app(NodeState::class)->isStandby()) {
            rescue(fn () => app(NodeState::class)->recordFailedSignIn(request()->ip()));
        }
    }

    /**
     * @param  bool  $byAccount  Whether the account's owner did this. False for a failed attempt, which could be anyone.
     */
    public function record(string $action, ?Authenticatable $account, array $details = [], bool $byAccount = true): void
    {
        AuditLog::create([
            'user_id' => $byAccount ? $account?->getAuthIdentifier() : null,
            'team_id' => null,
            'action' => $action,
            'resource_type' => $account ? 'user' : null,
            'resource_id' => $account?->getAuthIdentifier(),
            'details' => $details + ($account ? ['email' => $account->email] : []),
            'ip_address' => request()->ip(),
        ]);

        if (app(NodeState::class)->isStandby()) {
            Log::warning("Standby node: {$action}.", ['ip' => request()->ip()]);
        }
    }
}
