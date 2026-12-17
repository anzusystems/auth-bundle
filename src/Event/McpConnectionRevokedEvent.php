<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Event;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use Symfony\Contracts\EventDispatcher\Event;

final class McpConnectionRevokedEvent extends Event
{
    public function __construct(
        public readonly McpConnectionRevocation $revocation,
    ) {
    }
}
