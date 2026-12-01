<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Configuration;

use AnzuSystems\CommonBundle\Helper\StringHelper;
use InvalidArgumentException;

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
        self::assertAllowedClientHosts($allowedClientHosts);
    }

    /**
     * @param array<array-key, mixed> $allowedClientHosts
     *
     * @throws InvalidArgumentException
     */
    public static function assertAllowedClientHosts(array $allowedClientHosts): void
    {
        if (array_any($allowedClientHosts, static fn (mixed $host): bool => is_string($host) && StringHelper::isNotEmpty(trim($host)))) {
            return;
        }

        throw new InvalidArgumentException('Required non-empty allowed_hosts at path "anzu_systems_auth.mcp_oauth.client_metadata.allowed_hosts", otherwise every client is refused.');
    }
}
