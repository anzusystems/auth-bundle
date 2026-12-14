<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class McpOAuthCodeDto
{
    #[Serialize]
    public ?string $signature = null;

    public function __construct(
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
        public readonly int $userId,
        #[Serialize]
        public readonly McpOAuthConsentDto $tools,
    ) {
    }
}
