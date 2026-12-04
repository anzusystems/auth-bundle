<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;

final readonly class McpOAuthAuthorizationRequestAdmDto
{
    public function __construct(
        #[Serialize]
        public string $requestId,
        #[Serialize]
        public string $clientId,
        #[Serialize]
        public string $clientName,
        #[Serialize]
        public string $clientHost,
        #[Serialize]
        public string $redirectUriHost,
        #[Serialize]
        public bool $redirectUriLoopback,
        #[Serialize]
        public DateTimeImmutable $expiresAt,
    ) {
    }
}
