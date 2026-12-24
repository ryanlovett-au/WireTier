<?php

namespace App\Http\Middleware;

use App\Services\Node\NodeState;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Keeps a standby node inert: the only things it serves are sign-in and the
 * failover page. Everything else (registration, password resets, every app
 * page and action) is closed until the node is promoted.
 */
class RestrictStandbyNode
{
    private const ALLOWED_ROUTES = ['login', 'login.store', 'logout', 'two-factor.login', 'two-factor.login.store', 'node.console'];

    /** Livewire components that may be updated while on standby. */
    private const ALLOWED_COMPONENTS = ['pages::node'];

    public function __construct(protected NodeState $state) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $this->state->isStandby()) {
            return $next($request);
        }

        $route = (string) $request->route()?->getName();

        if (in_array($route, self::ALLOWED_ROUTES, true)) {
            return $next($request);
        }

        if (str_ends_with($route, 'livewire.update')) {
            abort_unless($this->onlyAllowedComponents($request), 503, 'This node is on standby.');

            return $next($request);
        }

        if ($request->isMethod('GET')) {
            return redirect()->route('node.console');
        }

        abort(503, 'This node is on standby.');
    }

    /** Whether every component in a Livewire update request is on the allow-list. */
    protected function onlyAllowedComponents(Request $request): bool
    {
        $components = $request->input('components');

        if (! is_array($components) || $components === []) {
            return false;
        }

        foreach ($components as $component) {
            $snapshot = json_decode((string) data_get($component, 'snapshot'), true);

            if (! in_array(data_get($snapshot, 'memo.name'), self::ALLOWED_COMPONENTS, true)) {
                return false;
            }
        }

        return true;
    }
}
