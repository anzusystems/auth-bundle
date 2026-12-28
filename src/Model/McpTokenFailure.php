<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\CommonBundle\Log\Model\ApiLogAuthFailure;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

final readonly class McpTokenFailure
{
    public const string LOG_MESSAGE = 'MCP token refused.';

    /**
     * @param array<string, string>|null $params the logged route parameters
     */
    public function __construct(
        public McpTokenFailureReason $reason,
        public ?McpTokenKind $kind,
        public ?McpConnection $connection = null,
        public ?int $userId = null,
        public ApiLogChannel $channel = ApiLogChannel::Mcp,
        public ?array $params = null,
    ) {
    }

    public static function createWithoutConnection(McpTokenFailureReason $reason, ?McpTokenKind $kind): self
    {
        return new self(reason: $reason, kind: $kind);
    }

    public static function createForPersonalAccessToken(
        McpTokenFailureReason $reason,
        ?AbstractPersonalAccessToken $personalAccessToken = null,
    ): self {
        return new self(
            reason: $reason,
            kind: McpTokenKind::PersonalAccessToken,
            connection: $personalAccessToken?->getMcpConnection(),
            userId: $personalAccessToken?->getUser()->getId(),
        );
    }

    public static function createForGrant(
        McpTokenFailureReason $reason,
        McpTokenKind $kind,
        ?AbstractMcpOAuthGrant $grant = null,
    ): self {
        return new self(
            reason: $reason,
            kind: $kind,
            connection: $grant?->getMcpConnection(),
            userId: $grant?->getUser()->getId(),
        );
    }

    /**
     * @param array<string, string>|null $params
     */
    public function withRequestContext(ApiLogChannel $channel, ?array $params): self
    {
        return clone ($this, [
            'channel' => $channel,
            'params' => $params,
        ]);
    }

    /**
     * @return array{
     *     reason: string,
     *     tokenKind: string|null,
     *     credentialType: string|null,
     *     credentialId: int|null,
     *     userId: int|null,
     *     clientId: string|null,
     * }
     */
    public function toLogContext(): array
    {
        return [
            'reason' => $this->reason->value,
            'tokenKind' => $this->kind?->value,
            'credentialType' => $this->connection?->authMethod->value,
            'credentialId' => $this->connection?->id,
            'userId' => $this->userId,
            'clientId' => $this->connection?->clientId,
        ];
    }

    public function toApiLogAuthFailure(): ApiLogAuthFailure
    {
        return new ApiLogAuthFailure(
            channel: $this->connection->channel ?? $this->channel,
            failureReason: $this->reason->value,
            tokenKind: $this->kind?->value,
            connection: $this->connection,
            userId: $this->userId,
            params: $this->params,
        );
    }

    /**
     * @phpstan-assert-if-true McpConnection $this->connection
     */
    public function isLimitedByConnection(): bool
    {
        // The engine skips revoked and expired connections, so a limit per IP is enough for their refusals. An expired
        // access token of an active connection has the reason Expired too and shares that limit.
        return $this->connection instanceof McpConnection
            && false === $this->reason->in([McpTokenFailureReason::Revoked, McpTokenFailureReason::Expired]);
    }
}
