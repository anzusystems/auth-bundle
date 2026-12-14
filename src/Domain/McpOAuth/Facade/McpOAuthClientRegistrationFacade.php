<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRegistrationException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientRegistrationResponseDto;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use JsonException;
use Psr\Log\LoggerInterface;

/**
 * Stores nothing, so it works in the read-only mode too: a client gets the client_id of the registered client whose
 * prefix its redirect URIs have. The redirect URIs of no client are left out of the answer, because a client may list
 * addresses of its other environments that /oauth/authorize refuses anyway.
 */
final class McpOAuthClientRegistrationFacade
{
    use SerializerAwareTrait;

    public const string LOG_MESSAGE_REGISTERED = 'MCP OAuth client registered.';
    public const string LOG_MESSAGE_REFUSED = 'MCP OAuth client registration refused.';

    private const string CONTENT_TYPE_JSON = 'application/json';
    private const string FIELD_REDIRECT_URIS = 'redirect_uris';
    private const array LOGGED_FIELDS = [self::FIELD_REDIRECT_URIS, 'grant_types', 'response_types', 'token_endpoint_auth_method', 'client_name'];
    private const int LOGGED_VALUE_MAX_LENGTH = 512;
    private const int LOGGED_LIST_MAX_ITEMS = 10;

    public function __construct(
        private readonly McpOAuthConfiguration $configuration,
        private readonly McpOAuthRedirectUriChecker $redirectUriChecker,
        private readonly LoggerInterface $logger,
    ) {
    }

    /**
     * @throws McpOAuthRegistrationException
     */
    public function register(?string $contentType, string $content): McpOAuthClientRegistrationResponseDto
    {
        $data = [];
        try {
            $data = $this->decode(contentType: $contentType, content: $content);
            $registeredClient = $this->resolveRegisteredClient($data);
            $client = $this->createClientMetadata($data);
        } catch (McpOAuthRegistrationException $exception) {
            $this->logger->info(self::LOG_MESSAGE_REFUSED, [...$this->createLogContext($data), 'error' => $exception->error]);

            throw $exception;
        }
        $this->logger->info(self::LOG_MESSAGE_REGISTERED, $this->createLogContext($data));

        return new McpOAuthClientRegistrationResponseDto(
            clientId: $registeredClient->clientId,
            clientName: $registeredClient->clientName,
            redirectUris: $this->findAllowedRedirectUris(registeredClient: $registeredClient, redirectUris: $client->redirectUris),
            grantTypes: $client->grantTypes ?? McpOAuthClientRegistrationResponseDto::DEFAULT_GRANT_TYPES,
            responseTypes: $client->responseTypes ?? McpOAuthClientRegistrationResponseDto::DEFAULT_RESPONSE_TYPES,
        );
    }

    /**
     * @return array<string, mixed>
     *
     * @throws McpOAuthRegistrationException
     */
    private function decode(?string $contentType, string $content): array
    {
        if (false === str_starts_with(strtolower((string) $contentType), self::CONTENT_TYPE_JSON)
            || strlen($content) > McpOAuthClientMetadataDto::MAX_DOCUMENT_BYTES
        ) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_CLIENT_METADATA);
        }
        try {
            $data = json_decode(json: $content, associative: true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_CLIENT_METADATA, $exception);
        }
        if (false === is_array($data) || false === array_all(array_keys($data), static fn (int|string $key): bool => is_string($key))) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_CLIENT_METADATA);
        }

        return $data;
    }

    /**
     * @param array<string, mixed> $data
     *
     * @throws McpOAuthRegistrationException
     */
    private function resolveRegisteredClient(array $data): McpOAuthRegisteredClient
    {
        $redirectUris = $data[self::FIELD_REDIRECT_URIS] ?? null;
        if (false === is_array($redirectUris) || false === array_is_list($redirectUris)) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_REDIRECT_URI);
        }
        $registeredClients = array_map($this->findRegisteredClientByRedirectUri(...), $redirectUris)
            |> array_filter(...)
            |> array_values(...);
        $registeredClient = array_first($registeredClients);
        if (null === $registeredClient
            || false === array_all(
                $registeredClients,
                static fn (McpOAuthRegisteredClient $client): bool => StringHelper::isSame($client->clientId, $registeredClient->clientId),
            )
        ) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_REDIRECT_URI);
        }

        return $registeredClient;
    }

    /**
     * @param array<mixed> $redirectUris
     *
     * @return list<string>
     */
    private function findAllowedRedirectUris(McpOAuthRegisteredClient $registeredClient, array $redirectUris): array
    {
        return array_filter(
            $redirectUris,
            fn (mixed $redirectUri): bool => is_string($redirectUri)
                && $this->redirectUriChecker->isAllowedForRegistration(client: $registeredClient, redirectUri: $redirectUri),
        ) |> array_values(...);
    }

    private function findRegisteredClientByRedirectUri(mixed $redirectUri): ?McpOAuthRegisteredClient
    {
        if (false === is_string($redirectUri)) {
            return null;
        }

        return array_find(
            $this->configuration->registrationClients,
            fn (McpOAuthRegisteredClient $client): bool => $this->redirectUriChecker->isAllowedForRegistration(client: $client, redirectUri: $redirectUri),
        );
    }

    /**
     * @param array<string, mixed> $data
     *
     * @throws McpOAuthRegistrationException
     */
    private function createClientMetadata(array $data): McpOAuthClientMetadataDto
    {
        try {
            $client = $this->serializer->fromArray($data, McpOAuthClientMetadataDto::class);
        } catch (SerializerException $exception) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_CLIENT_METADATA, $exception);
        }
        if (false === $this->isListContaining($client->grantTypes, McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE)
            || false === $this->isListContaining($client->responseTypes, McpOAuthAuthorizationServerMetadataDto::RESPONSE_TYPE_CODE)
        ) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_CLIENT_METADATA);
        }

        return $client;
    }

    /**
     * @param array<mixed>|null $values
     */
    private function isListContaining(?array $values, string $value): bool
    {
        if (null === $values) {
            return true;
        }

        return array_is_list($values)
            && array_all($values, static fn (mixed $item): bool => is_string($item))
            && in_array(needle: $value, haystack: $values, strict: true);
    }

    /**
     * @param array<string, mixed> $data
     *
     * @return array<string, mixed>
     */
    private function createLogContext(array $data): array
    {
        $context = [];
        foreach (self::LOGGED_FIELDS as $field) {
            $context[$field] = $this->normalizeLoggedValue($data[$field] ?? null);
        }

        return $context;
    }

    /**
     * @return string|list<string>|null
     */
    private function normalizeLoggedValue(mixed $value): string|array|null
    {
        if (null === $value) {
            return null;
        }
        if (is_string($value)) {
            return $this->shortenLoggedString($value);
        }
        if (is_array($value) && array_is_list($value) && array_all($value, static fn (mixed $item): bool => is_string($item))) {
            return array_map(
                $this->shortenLoggedString(...),
                array_slice(array: $value, offset: 0, length: self::LOGGED_LIST_MAX_ITEMS),
            );
        }

        return get_debug_type($value);
    }

    private function shortenLoggedString(string $value): string
    {
        return mb_substr(string: $value, start: 0, length: self::LOGGED_VALUE_MAX_LENGTH);
    }
}
