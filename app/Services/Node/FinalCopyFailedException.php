<?php

namespace App\Services\Node;

/**
 * Stepping down was stopped because the other node could not be sent a final
 * copy. The administrator may choose to step down without one.
 */
class FinalCopyFailedException extends NodeException {}
