<?php

namespace App\Http\Controllers;

use App\Services\Node\NodeState;
use Illuminate\Http\Response;

/**
 * Health check for a load balancer: 200 on the node serving users, 503 on a
 * standby. It says nothing else about the node and needs no sign-in.
 */
class NodeHealthController extends Controller
{
    public function __invoke(NodeState $state): Response
    {
        $standby = $state->isStandby();

        return response($standby ? 'STANDBY' : 'OK', $standby ? 503 : 200)
            ->header('Content-Type', 'text/plain')
            ->header('Cache-Control', 'no-store');
    }
}
