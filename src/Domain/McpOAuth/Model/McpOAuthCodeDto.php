<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpOAuthCodeDto
{
    public function __construct(
        #[Serialize]
        public string $clientId,
        #[Serialize]
        public string $clientName,
        #[Serialize]
        public string $redirectUri,
        #[Serialize]
        public string $codeChallenge,
        #[Serialize]
        public string $resource,
        #[Serialize]
        public int $userId,
        #[Serialize]
        public McpOAuthConsentDto $tools,
    ) {
    }
}
