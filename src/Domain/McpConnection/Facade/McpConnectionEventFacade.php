<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Facade;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;

final readonly class McpConnectionEventFacade
{
    public function __construct(
        private ApiLogCollector $apiLogCollector,
        private ?ApiAlertRevocationFacade $alertRevocationFacade = null,
    ) {
    }

    public function recordCreated(AbstractPersonalAccessToken|AbstractMcpOAuthGrant $credential): void
    {
        $this->apiLogCollector->recordConnectionEvent(
            connection: $credential->getMcpConnection(),
            userId: (int) $credential->getUser()->getId(),
            operation: ApiLogConnectionOperation::Created,
        );
    }

    public function recordRevoked(AbstractPersonalAccessToken|AbstractMcpOAuthGrant $credential, McpConnectionRevocationCause $cause): void
    {
        $connection = $credential->getMcpConnection();
        $this->apiLogCollector->recordConnectionEvent(
            connection: $connection,
            userId: (int) $credential->getUser()->getId(),
            operation: $cause->operation,
            params: $cause->toApiLogParams(),
        );
        $this->alertRevocationFacade?->process(new McpConnectionRevocation(connection: $connection, cause: $cause));
    }
}
