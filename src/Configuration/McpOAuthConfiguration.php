<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Configuration;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use InvalidArgumentException;

final readonly class McpOAuthConfiguration
{
    public const string CONSENT_URL_REQUEST_ID_PLACEHOLDER = '{requestId}';
    // The "/" right after the host keeps https://host.com.evil.com/ from passing as the prefix https://host.com/.
    public const string REGISTRATION_REDIRECT_URI_PREFIX_PATTERN = '~^https://[a-z0-9-]+(?:\.[a-z0-9-]+)+/[A-Za-z0-9._\~/-]*\z~';

    private const array REGISTRATION_CLIENT_ID_FORBIDDEN_CHARACTERS = [':', '/'];

    /**
     * @param list<string> $allowedClientHosts
     * @param list<McpOAuthRegisteredClient> $registrationClients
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
        public bool $registrationEnabled = false,
        public array $registrationClients = [],
    ) {
        self::assertAllowedClientHosts($allowedClientHosts);
    }

    public static function isRegistrationClientIdValid(string $clientId): bool
    {
        return StringHelper::isNotEmpty($clientId)
            && mb_strlen($clientId) <= AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH
            && array_all(
                self::REGISTRATION_CLIENT_ID_FORBIDDEN_CHARACTERS,
                static fn (string $character): bool => false === str_contains($clientId, $character),
            );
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

    public function findRegisteredClient(string $clientId): ?McpOAuthRegisteredClient
    {
        if (false === $this->registrationEnabled) {
            return null;
        }

        return array_find(
            $this->registrationClients,
            static fn (McpOAuthRegisteredClient $client): bool => StringHelper::isSame($client->clientId, $clientId),
        );
    }

    /**
     * Ignores registrationEnabled: connections of a non-rotating client keep refreshing without rotation after the
     * registration is switched off, because their client would refuse a rotated refresh token.
     */
    public function isNonRotatingClientId(string $clientId): bool
    {
        return array_any(
            $this->registrationClients,
            static fn (McpOAuthRegisteredClient $client): bool => false === $client->rotateRefreshToken
                && StringHelper::isSame($client->clientId, $clientId),
        );
    }

    private static function isBlankOrHostName(string $host): bool
    {
        $host = trim($host);

        return StringHelper::isEmpty($host) || false !== filter_var(value: $host, filter: FILTER_VALIDATE_DOMAIN, options: FILTER_FLAG_HOSTNAME);
    }
}
