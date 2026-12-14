<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthDecision;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;

final class McpOAuthAuthorizationRequestDto
{
    #[Serialize]
    public McpOAuthDecision $decision = McpOAuthDecision::Default;

    #[Serialize]
    public ?string $approvalHash = null;

    #[Serialize]
    public ?string $signature = null;

    #[Serialize]
    public ?int $userId = null;

    #[Serialize]
    public McpOAuthConsentDto $tools;

    public function __construct(
        #[Serialize]
        public readonly string $requestId,
        #[Serialize]
        public readonly string $clientId,
        #[Serialize]
        public readonly string $clientName,
        #[Serialize]
        public readonly string $redirectUri,
        #[Serialize]
        public readonly string $codeChallenge,
        #[Serialize]
        public readonly string $resource,
        #[Serialize]
        public readonly string $browserBindingHash,
        #[Serialize]
        public readonly DateTimeImmutable $expiresAt,
        #[Serialize]
        public readonly ?string $state = null,
    ) {
        $this->tools = new McpOAuthConsentDto();
    }
}
