<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Configuration;

final readonly class McpOAuthRegisteredClient
{
    public function __construct(
        public string $clientId,
        public string $clientName,
        public string $redirectUriPrefix,
        public bool $rotateRefreshToken = true,
    ) {
    }
}
