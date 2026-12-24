<?php

namespace App\Services\Node;

/**
 * The other node did not answer, so this node cannot tell whether it is down
 * or merely out of reach. A person has to confirm before promotion goes on.
 */
class PeerUnreachableException extends NodeException {}
