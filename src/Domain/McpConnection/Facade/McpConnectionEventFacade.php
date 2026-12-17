<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Throwable;

final readonly class McpConnectionEventFacade
{
    public const string LOG_MESSAGE_LISTENER_FAILED = 'MCP connection revoked event listener failed.';

    public function __construct(
        private ApiLogCollector $apiLogCollector,
        private EventDispatcherInterface $eventDispatcher,
        private LoggerInterface $logger,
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

    public function recordRevoked(McpConnection $connection, int $userId, ?int $byUserId): void
    {
        $this->recordRevocation(
            revocation: new McpConnectionRevocation(
                connection: $connection,
                userId: $userId,
                operation: ApiLogConnectionOperation::Revoked,
                byUserId: $byUserId,
            ),
            params: ['byUserId' => $byUserId],
        );
    }

    public function recordReuseRevoked(McpConnection $connection, int $userId): void
    {
        $this->recordRevocation(
            revocation: new McpConnectionRevocation(
                connection: $connection,
                userId: $userId,
                operation: ApiLogConnectionOperation::ReuseRevoked,
            ),
            params: null,
        );
    }

    public function recordLeakRevoked(McpConnection $connection, int $userId, McpTokenLeak $leak): void
    {
        $this->recordRevocation(
            revocation: new McpConnectionRevocation(
                connection: $connection,
                userId: $userId,
                operation: ApiLogConnectionOperation::LeakRevoked,
                leak: $leak,
            ),
            params: [
                'origin' => $leak->origin->value,
                'source' => $leak->source,
                'url' => $leak->url,
                'tokenKind' => $leak->tokenKind->value,
            ],
        );
    }

    public function recordAutoRevoked(McpConnection $connection, int $userId, string $rule, int $alertId): void
    {
        $this->recordRevocation(
            revocation: new McpConnectionRevocation(
                connection: $connection,
                userId: $userId,
                operation: ApiLogConnectionOperation::AutoRevoked,
            ),
            params: [
                'rule' => $rule,
                'alertId' => $alertId,
            ],
        );
    }

    /**
     * @param array<string, mixed>|null $params
     */
    private function recordRevocation(McpConnectionRevocation $revocation, ?array $params): void
    {
        $this->apiLogCollector->recordConnectionEvent(
            connection: $revocation->connection,
            userId: $revocation->userId,
            operation: $revocation->operation,
            params: $params,
        );
        try {
            $this->eventDispatcher->dispatch(new McpConnectionRevokedEvent($revocation));
        } catch (Throwable $exception) {
            // The revocation is stored, so a failing listener must not make the caller report it as failed.
            $this->logger->error(self::LOG_MESSAGE_LISTENER_FAILED, [
                'operation' => $revocation->operation->value,
                'tokenType' => $revocation->connection->authMethod->value,
                'tokenId' => $revocation->connection->id,
                'userId' => $revocation->userId,
                'exception' => $exception,
            ]);
        }
    }
}
