<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Configuration;

final readonly class McpOAuthConfiguration
{
    public const string CONSENT_URL_REQUEST_ID_PLACEHOLDER = '{requestId}';

    /**
     * @param list<string> $allowedClientHosts
     */
    public function __construct(
        public string $issuer,
        public string $resourceRoute,
        public string $resourceName,
        public string $consentUrl,
        public int $accessTokenLifetime,
        public int $refreshTokenLifetime,
        public int $grantLifetime,
        public array $allowedClientHosts,
    ) {
    }
}
