<?php

namespace App\Services\Node;

/** Another failover operation (a copy, the watchdog or a role change) is running on this node. */
class NodeBusyException extends NodeException {}
