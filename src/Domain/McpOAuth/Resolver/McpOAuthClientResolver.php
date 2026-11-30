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
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Psr\Cache\InvalidArgumentException;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final readonly class McpOAuthClientResolver
{
    public const int CACHE_SECONDS = 3_600;
    public const int MAX_CLIENT_ID_LENGTH = 255;
    public const int MAX_CLIENT_NAME_LENGTH = 255;

    private const int HTTPS_PORT = 443;
    private const string CACHE_KEY_PREFIX = 'mcp_oauth_client_metadata_';

    public function __construct(
        private McpOAuthConfiguration $configuration,
        private McpOAuthClientMetadataClient $client,
        private McpOAuthRedirectUriChecker $redirectUriChecker,
        private CacheInterface $cache,
    ) {
    }

    /**
     * @throws McpOAuthPageException
     */
    public function resolveByClientId(string $clientId): McpOAuthClientMetadataDto
    {
        if (false === $this->isAllowedClientId($clientId)) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
        }

        try {
            return $this->cache->get(
                self::CACHE_KEY_PREFIX . hash('sha256', $clientId),
                function (ItemInterface $item) use ($clientId): McpOAuthClientMetadataDto {
                    $item->expiresAfter(self::CACHE_SECONDS);

                    return $this->fetchValidClientMetadata($clientId);
                },
            );
        } catch (InvalidArgumentException $exception) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient, $exception);
        }
    }

    public function resolveClientName(McpOAuthClientMetadataDto $client): string
    {
        $clientName = trim((string) $client->clientName);
        if (StringHelper::isEmpty($clientName)) {
            return (string) parse_url($client->clientId, PHP_URL_HOST);
        }

        return mb_substr(string: $clientName, start: 0, length: self::MAX_CLIENT_NAME_LENGTH);
    }

    private function isAllowedClientId(string $clientId): bool
    {
        if (mb_strlen($clientId) > self::MAX_CLIENT_ID_LENGTH) {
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

        return StringHelper::isSame(strtolower($scheme), McpOAuthRedirectUriChecker::SCHEME_HTTPS)
            && self::HTTPS_PORT === $port
            && in_array(needle: strtolower($host), haystack: array_map(strtolower(...), $this->configuration->allowedClientHosts), strict: true);
    }

    /**
     * @throws McpOAuthPageException
     */
    private function fetchValidClientMetadata(string $clientId): McpOAuthClientMetadataDto
    {
        $client = $this->client->fetchClientMetadata($clientId);
        if (false === $this->isValid($client, $clientId)) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
        }

        return $client;
    }

    private function isValid(McpOAuthClientMetadataDto $client, string $clientId): bool
    {
        if (StringHelper::isNotSame($client->clientId, $clientId) || empty($client->redirectUris)) {
            return false;
        }
        $hasInvalidRedirectUri = array_any(
            $client->redirectUris,
            fn (mixed $redirectUri): bool => false === is_string($redirectUri)
                || false === $this->redirectUriChecker->isAcceptable($redirectUri),
        );
        if ($hasInvalidRedirectUri) {
            return false;
        }
        $authMethod = $client->tokenEndpointAuthMethod;
        if (is_string($authMethod) && StringHelper::isNotSame($authMethod, McpOAuthAuthorizationServerMetadataDto::TOKEN_ENDPOINT_AUTH_METHOD_NONE)) {
            return false;
        }
        $grantTypes = $client->grantTypes;

        return null === $grantTypes
            || in_array(needle: McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE, haystack: $grantTypes, strict: true);
    }
}
