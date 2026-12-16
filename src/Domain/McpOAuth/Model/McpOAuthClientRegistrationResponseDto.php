<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpOAuthClientRegistrationResponseDto
{
    public const array DEFAULT_GRANT_TYPES = [
        McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE,
        McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_REFRESH_TOKEN,
    ];
    public const array DEFAULT_RESPONSE_TYPES = [McpOAuthAuthorizationServerMetadataDto::RESPONSE_TYPE_CODE];

    /**
     * @param list<string> $redirectUris
     * @param list<string> $grantTypes
     * @param list<string> $responseTypes
     */
    public function __construct(
        #[Serialize(serializedName: 'client_id')]
        public string $clientId,
        #[Serialize(serializedName: 'client_name')]
        public string $clientName,
        #[Serialize(serializedName: 'redirect_uris')]
        public array $redirectUris,
        #[Serialize(serializedName: 'grant_types')]
        public array $grantTypes = self::DEFAULT_GRANT_TYPES,
        #[Serialize(serializedName: 'response_types')]
        public array $responseTypes = self::DEFAULT_RESPONSE_TYPES,
        #[Serialize(serializedName: 'token_endpoint_auth_method')]
        public string $tokenEndpointAuthMethod = McpOAuthAuthorizationServerMetadataDto::TOKEN_ENDPOINT_AUTH_METHOD_NONE,
    ) {
    }
}
