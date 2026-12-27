<?php

namespace App\Providers;

use App\Listeners\RecordAccountSecurityEvents;
use App\Models\AuditLog;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Events\Verified;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\ServiceProvider;
use Illuminate\Validation\Rules\Password;
use Livewire\Livewire;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        $this->configureDefaults();
        $this->registerAuditListeners();
        $this->configureEmailedLinks();

        // Team invitations are accepted when the invited address is verified,
        // never at registration (see User::acceptPendingInvitations()).
        Event::listen(Verified::class, function (Verified $event) {
            if ($event->user instanceof User) {
                $event->user->acceptPendingInvitations();
            }
        });

        Livewire::setUpdateRoute(function ($handle) {
            // throttle:300,1 (per user) caps flooding of heavy actions while
            // leaving room for polling and the debounced live rules editor.
            return Route::post('/livewire/update', $handle)
                ->middleware(['web', 'auth', 'throttle:300,1']);
        });
    }

    protected function registerAuditListeners(): void
    {
        Event::subscribe(RecordAccountSecurityEvents::class);

        Event::listen(Login::class, function (Login $event) {
            AuditLog::record('auth.login', teamId: null);
        });

        Event::listen(Logout::class, function (Logout $event) {
            AuditLog::record('auth.logout', teamId: null);
        });

        Event::listen(Registered::class, function (Registered $event) {
            AuditLog::record('auth.registered', details: ['email' => $event->user->email], teamId: null);
        });
    }

    /**
     * Password reset and verification links use APP_URL, not the address the
     * request came in on. Otherwise a request with a forged Host header could
     * have us email someone a genuine reset link to an attacker's server.
     */
    protected function configureEmailedLinks(): void
    {
        ResetPassword::createUrlUsing(fn ($user, string $token) => $this->onOwnAddress(
            fn () => route('password.reset', ['token' => $token, 'email' => $user->getEmailForPasswordReset()]),
        ));

        VerifyEmail::createUrlUsing(fn ($user) => $this->onOwnAddress(
            fn () => URL::temporarySignedRoute('verification.verify', now()->addMinutes((int) config('auth.verification.expire', 60)), [
                'id' => $user->getKey(),
                'hash' => sha1($user->getEmailForVerification()),
            ]),
        ));
    }

    /** Build a URL on APP_URL. Local development keeps the address in use, which often has another port. */
    protected function onOwnAddress(callable $build): string
    {
        if (! app()->isProduction()) {
            return $build();
        }

        URL::useOrigin(config('app.url'));
        URL::forceScheme(parse_url((string) config('app.url'), PHP_URL_SCHEME) ?: 'https');

        try {
            return $build();
        } finally {
            URL::useOrigin(null);
            URL::forceScheme(null);
        }
    }

    /**
     * Configure default behaviors for production-ready applications.
     */
    protected function configureDefaults(): void
    {
        Date::use(CarbonImmutable::class);

        DB::prohibitDestructiveCommands(
            app()->isProduction(),
        );

        Password::defaults(fn (): ?Password => app()->isProduction()
            ? Password::min(12)
                ->mixedCase()
                ->letters()
                ->numbers()
                ->symbols()
                ->uncompromised()
            : null,
        );
    }
}
