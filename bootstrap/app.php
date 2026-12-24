<?php

use App\Http\Controllers\NodeHealthController;
use App\Http\Middleware\RequireTeamTwoFactor;
use App\Http\Middleware\RestrictStandbyNode;
use App\Http\Middleware\SecurityHeaders;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        commands: __DIR__.'/../routes/console.php',
        // Health check for load balancers: healthy on the node serving users,
        // unhealthy on a standby. Outside the web group, so it needs no
        // session and no sign-in.
        then: fn () => Route::get('/up', NodeHealthController::class)->name('health'),
    )
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->web(append: [
            SecurityHeaders::class,
            RestrictStandbyNode::class,
        ]);

        // Tie every session to the account's password hash, so changing or
        // resetting the password signs out all other sessions.
        $middleware->authenticateSessions();

        $middleware->alias([
            'team.two-factor' => RequireTeamTwoFactor::class,
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        //
    })->create();
