<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class McpOAuthClientMetadataDto
{
    public const int MAX_DOCUMENT_BYTES = 5_120;

    #[Serialize(serializedName: 'client_id')]
    public string $clientId = '';

    /**
     * @var array<mixed>
     */
    #[Serialize(serializedName: 'redirect_uris')]
    public array $redirectUris = [];

    #[Serialize(serializedName: 'client_name')]
    public ?string $clientName = null;

    #[Serialize(serializedName: 'token_endpoint_auth_method')]
    public ?string $tokenEndpointAuthMethod = null;

    /**
     * @var array<mixed>|null
     */
    #[Serialize(serializedName: 'token_endpoint_auth_methods_supported')]
    public ?array $tokenEndpointAuthMethodsSupported = null;

    /**
     * @var array<mixed>|null
     */
    #[Serialize(serializedName: 'grant_types')]
    public ?array $grantTypes = null;

    /**
     * @var array<mixed>|null
     */
    #[Serialize(serializedName: 'response_types')]
    public ?array $responseTypes = null;

    public function isAuthorizationCodeGrantAllowed(): bool
    {
        return self::isListContaining($this->grantTypes, McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE);
    }

    public function isCodeResponseTypeAllowed(): bool
    {
        return self::isListContaining($this->responseTypes, McpOAuthAuthorizationServerMetadataDto::RESPONSE_TYPE_CODE);
    }

    /**
     * @param array<mixed>|null $values
     */
    private static function isListContaining(?array $values, string $value): bool
    {
        if (null === $values) {
            return true;
        }

        return array_is_list($values)
            && array_all($values, static fn (mixed $item): bool => is_string($item))
            && in_array(needle: $value, haystack: $values, strict: true);
    }
}
