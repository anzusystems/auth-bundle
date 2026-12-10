<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Resolver;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthPageException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\HttpClient\McpOAuthClientMetadataClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Psr\Cache\InvalidArgumentException;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final readonly class McpOAuthClientResolver
{
    public const int CACHE_SECONDS = 3_600;
    public const int REFUSED_CACHE_SECONDS = 60;

    private const int HTTPS_PORT = 443;
    private const string CACHE_KEY_PREFIX = 'mcp_oauth_client_metadata_';

    public function __construct(
        private McpOAuthConfiguration $configuration,
        private McpOAuthClientMetadataClient $client,
        private CacheInterface $cache,
    ) {
    }

    /**
     * @throws McpOAuthPageException
     * @throws InvalidArgumentException
     */
    public function resolveByClientId(string $clientId): McpOAuthClientMetadataDto
    {
        if (false === $this->isAllowedClientId($clientId)) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
        }

        $client = $this->cache->get(
            self::CACHE_KEY_PREFIX . hash('sha256', $clientId),
            fn (ItemInterface $item): ?McpOAuthClientMetadataDto => $this->fetchValidClientMetadata(item: $item, clientId: $clientId),
        );

        return $client ?? throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
    }

    public function resolveClientName(McpOAuthClientMetadataDto $client): string
    {
        $clientName = trim((string) $client->clientName);
        if (StringHelper::isEmpty($clientName)) {
            return (string) parse_url($client->clientId, PHP_URL_HOST);
        }

        return mb_substr(string: $clientName, start: 0, length: AbstractMcpOAuthGrant::CLIENT_NAME_MAX_LENGTH);
    }

    private function isAllowedClientId(string $clientId): bool
    {
        if (mb_strlen($clientId) > AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH) {
            return false;
        }
        $parts = parse_url($clientId);
        if (false === is_array($parts)) {
            return false;
        }
        $scheme = $parts['scheme'] ?? null;
        $host = $parts['host'] ?? null;
        $port = $parts['port'] ?? self::HTTPS_PORT;
        if (false === is_string($scheme) || false === is_string($host)) {
            return false;
        }
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            return false;
        }

        $allowedHosts = array_map(
            static fn (string $allowedHost): string => trim($allowedHost) |> strtolower(...),
            $this->configuration->allowedClientHosts,
        );

        return StringHelper::isSame(strtolower($scheme), McpOAuthRedirectUriChecker::SCHEME_HTTPS)
            && self::HTTPS_PORT === $port
            && in_array(needle: strtolower($host), haystack: $allowedHosts, strict: true);
    }

    /**
     * A refused document is cached briefly as null, so random paths on an allowed host do not hold a worker each.
     */
    private function fetchValidClientMetadata(ItemInterface $item, string $clientId): ?McpOAuthClientMetadataDto
    {
        $item->expiresAfter(self::REFUSED_CACHE_SECONDS);
        try {
            $client = $this->client->fetchClientMetadata($clientId);
        } catch (McpOAuthPageException) {
            return null;
        }
        if (false === $this->isValid($client, $clientId)) {
            return null;
        }
        $item->expiresAfter(self::CACHE_SECONDS);

        return $client;
    }

    private function isValid(McpOAuthClientMetadataDto $client, string $clientId): bool
    {
        $redirectUris = $client->redirectUris;
        if (StringHelper::isNotSame($client->clientId, $clientId)
            || empty($redirectUris)
            || false === array_is_list($redirectUris)
            || false === array_all($redirectUris, static fn (mixed $redirectUri): bool => is_string($redirectUri))
        ) {
            return false;
        }
        if (false === $this->isPublicClient($client)) {
            return false;
        }
        $grantTypes = $client->grantTypes;

        return null === $grantTypes
            || in_array(needle: McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE, haystack: $grantTypes, strict: true);
    }

    /**
     * The token endpoint never authenticates a client, so a document is accepted when its client can also use no
     * authentication. ChatGPT names private_key_jwt as its method and lists none next to it.
     */
    private function isPublicClient(McpOAuthClientMetadataDto $client): bool
    {
        $authMethod = $client->tokenEndpointAuthMethod;
        if (false === is_string($authMethod)
            || StringHelper::isSame($authMethod, McpOAuthAuthorizationServerMetadataDto::TOKEN_ENDPOINT_AUTH_METHOD_NONE)
        ) {
            return true;
        }

        return in_array(
            needle: McpOAuthAuthorizationServerMetadataDto::TOKEN_ENDPOINT_AUTH_METHOD_NONE,
            haystack: $client->tokenEndpointAuthMethodsSupported ?? [],
            strict: true,
        );
    }
}
