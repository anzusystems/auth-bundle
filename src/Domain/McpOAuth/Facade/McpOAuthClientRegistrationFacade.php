<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRegistrationException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientRegistrationResponseDto;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use JsonException;
use Psr\Log\LoggerInterface;

/**
 * Stores nothing, so it works in the read-only mode too: every client gets the configured client_id, and its redirect
 * URIs are checked again on every authorization.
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
            $client = $this->createClientMetadata($data);
        } catch (McpOAuthRegistrationException $exception) {
            $this->logger->info(self::LOG_MESSAGE_REFUSED, [...$this->createLogContext($data), 'error' => $exception->error]);

            throw $exception;
        }
        $this->logger->info(self::LOG_MESSAGE_REGISTERED, $this->createLogContext($data));

        return new McpOAuthClientRegistrationResponseDto(
            clientId: $this->configuration->registrationClientId,
            clientName: $this->configuration->registrationClientName,
            redirectUris: $client->redirectUris,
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
     * The redirect URIs are checked before the serializer, which would report a wrong type as invalid_client_metadata.
     *
     * @param array<string, mixed> $data
     *
     * @throws McpOAuthRegistrationException
     */
    private function createClientMetadata(array $data): McpOAuthClientMetadataDto
    {
        $redirectUris = $data[self::FIELD_REDIRECT_URIS] ?? null;
        if (false === is_array($redirectUris)
            || empty($redirectUris)
            || false === array_is_list($redirectUris)
            || false === array_all(
                $redirectUris,
                fn (mixed $redirectUri): bool => is_string($redirectUri) && $this->redirectUriChecker->isAllowedForRegistration($redirectUri),
            )
        ) {
            throw new McpOAuthRegistrationException(McpOAuthException::ERROR_INVALID_REDIRECT_URI);
        }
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
     * The client is anonymous, so the log gets short strings and short lists only, never its own structure.
     *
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
