<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Model;

use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;

final readonly class McpConnectionRevocation
{
    public function __construct(
        public McpConnection $connection,
        public int $userId,
        public ApiLogConnectionOperation $operation,
        public ?int $byUserId = null,
        public ?McpTokenLeak $leak = null,
    ) {
    }
}
