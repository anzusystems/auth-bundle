<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Resolver;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthPageException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\HttpClient\McpOAuthClientMetadataClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Psr\Cache\InvalidArgumentException;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final class McpOAuthClientResolver
{
    use SerializerAwareTrait;

    public const int CACHE_SECONDS = 3_600;
    public const int REFUSED_CACHE_SECONDS = 60;
    public const string CACHE_KEY_PREFIX = 'mcp_oauth_signed_client_metadata_';
    public const string RECORD_SEPARATOR = ':';

    private const int HTTPS_PORT = 443;

    public function __construct(
        private readonly McpOAuthConfiguration $configuration,
        private readonly McpOAuthClientMetadataClient $client,
        private readonly CacheInterface $cache,
        private readonly McpTokenUtil $tokenUtil,
    ) {
    }

    /**
     * The cached record is signed, so a value written into the shared cache cannot add redirect URIs to a client.
     *
     * @throws McpOAuthPageException
     * @throws InvalidArgumentException
     * @throws SerializerException
     */
    public function resolveByClientId(string $clientId): McpOAuthClientMetadataDto
    {
        $registeredClient = $this->configuration->findRegisteredClient($clientId);
        if ($registeredClient instanceof McpOAuthRegisteredClient) {
            return $this->createRegisteredClient($registeredClient);
        }
        if (false === $this->isAllowedClientId($clientId)) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
        }

        $cacheKey = self::CACHE_KEY_PREFIX . hash('sha256', $clientId);
        $record = $this->getSignedClientMetadata(cacheKey: $cacheKey, clientId: $clientId);
        $client = $this->findVerifiedClient(record: $record, clientId: $clientId);
        if (is_string($record) && null === $client) {
            $this->cache->delete($cacheKey);
            $record = $this->getSignedClientMetadata(cacheKey: $cacheKey, clientId: $clientId);
            $client = $this->findVerifiedClient(record: $record, clientId: $clientId);
        }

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

    private function createRegisteredClient(McpOAuthRegisteredClient $registeredClient): McpOAuthClientMetadataDto
    {
        $client = new McpOAuthClientMetadataDto();
        $client->clientId = $registeredClient->clientId;
        $client->clientName = $registeredClient->clientName;

        return $client;
    }

    /**
     * @throws InvalidArgumentException
     */
    private function getSignedClientMetadata(string $cacheKey, string $clientId): ?string
    {
        return $this->cache->get(
            $cacheKey,
            fn (ItemInterface $item): ?string => $this->fetchSignedClientMetadata(item: $item, clientId: $clientId),
        );
    }

    /**
     * A refused document is cached briefly as null, so random paths on an allowed host do not hold a worker each.
     *
     * @throws SerializerException
     */
    private function fetchSignedClientMetadata(ItemInterface $item, string $clientId): ?string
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
        $json = $this->serializer->serialize($client);

        return $this->tokenUtil->createRecordSignature(purpose: McpHmacPurpose::ClientMetadataRecord, secret: $clientId, payload: $json)
            . self::RECORD_SEPARATOR
            . $json;
    }

    /**
     * @throws SerializerException
     */
    private function findVerifiedClient(?string $record, string $clientId): ?McpOAuthClientMetadataDto
    {
        if (null === $record || false === str_contains($record, self::RECORD_SEPARATOR)) {
            return null;
        }
        [$signature, $json] = explode(separator: self::RECORD_SEPARATOR, string: $record, limit: 2);
        if (false === $this->tokenUtil->isRecordSignatureMatching(
            signature: $signature,
            purpose: McpHmacPurpose::ClientMetadataRecord,
            secret: $clientId,
            payload: $json,
        )) {
            return null;
        }

        return $this->serializer->deserialize($json, McpOAuthClientMetadataDto::class);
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
