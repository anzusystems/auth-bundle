<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;

final readonly class McpTokenFailure
{
    public const string LOG_MESSAGE = 'MCP token refused.';

    public function __construct(
        public McpTokenFailureReason $reason,
        public McpTokenKind $kind,
        public ?int $tokenId = null,
        public ?int $userId = null,
        public ?string $clientId = null,
    ) {
    }

    public static function createForPersonalAccessToken(
        McpTokenFailureReason $reason,
        ?AbstractPersonalAccessToken $personalAccessToken = null,
    ): self {
        return new self(
            reason: $reason,
            kind: McpTokenKind::PersonalAccessToken,
            tokenId: $personalAccessToken?->getId(),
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
            tokenId: $grant?->getId(),
            userId: $grant?->getUser()->getId(),
            clientId: $grant?->getClientId(),
        );
    }

    /**
     * @return array{reason: string, tokenType: string, tokenId: int|null, userId: int|null, clientId: string|null}
     */
    public function toLogContext(): array
    {
        return [
            'reason' => $this->reason->value,
            'tokenType' => $this->kind->value,
            'tokenId' => $this->tokenId,
            'userId' => $this->userId,
            'clientId' => $this->clientId,
        ];
    }
}
