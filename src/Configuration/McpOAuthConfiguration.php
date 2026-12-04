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
        if (array_all($allowedClientHosts, static fn (mixed $host): bool => is_string($host))
            && array_any($allowedClientHosts, static fn (string $host): bool => trim($host) |> StringHelper::isNotEmpty(...))
            && array_all($allowedClientHosts, self::isBlankOrHostName(...))
        ) {
            return;
        }

        throw new InvalidArgumentException('Required allowed_hosts with at least one host and only host names at path "anzu_systems_auth.mcp_oauth.client_metadata.allowed_hosts", otherwise every client is refused.');
    }

    private static function isBlankOrHostName(string $host): bool
    {
        $host = trim($host);

        return StringHelper::isEmpty($host) || false !== filter_var(value: $host, filter: FILTER_VALIDATE_DOMAIN, options: FILTER_FLAG_HOSTNAME);
    }
}
