<?php

namespace App\Services\Node;

use RuntimeException;

/**
 * A failover step that could not be completed. The message is written for
 * the administrator running the step and is safe to show them.
 */
class NodeException extends RuntimeException
{
    public function describe(): string
    {
        return $this->getMessage();
    }
}
