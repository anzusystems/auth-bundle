<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Model;

use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;

final readonly class McpConnectionRevocation
{
    public function __construct(
        public McpConnection $connection,
        public McpConnectionRevocationCause $cause,
    ) {
    }
}
