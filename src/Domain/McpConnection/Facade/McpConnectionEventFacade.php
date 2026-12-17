<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Facade;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;

final readonly class McpConnectionEventFacade
{
    public function __construct(
        private ApiLogCollector $apiLogCollector,
        private ?ApiAlertRevocationFacade $alertRevocationFacade = null,
    ) {
    }

    public function recordCreated(McpConnection $connection, int $userId): void
    {
        $this->apiLogCollector->recordConnectionEvent(
            connection: $connection,
            userId: $userId,
            operation: ApiLogConnectionOperation::Created,
        );
    }

    public function recordRevoked(McpConnection $connection, int $userId, McpConnectionRevocationCause $cause): void
    {
        $this->apiLogCollector->recordConnectionEvent(
            connection: $connection,
            userId: $userId,
            operation: $cause->operation,
            params: $cause->toApiLogParams(),
        );
        $this->alertRevocationFacade?->process(new McpConnectionRevocation(
            connection: $connection,
            userId: $userId,
            operation: $cause->operation,
            byUserId: $cause->byUserId,
            leak: $cause->leak,
        ));
    }
}
