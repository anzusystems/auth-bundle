<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpOAuthAuthorizationServerMetadataDto
{
    public const string RESPONSE_TYPE_CODE = 'code';
    public const string GRANT_TYPE_AUTHORIZATION_CODE = 'authorization_code';
    public const string GRANT_TYPE_REFRESH_TOKEN = 'refresh_token';
    public const string CODE_CHALLENGE_METHOD_S256 = 'S256';
    public const string TOKEN_ENDPOINT_AUTH_METHOD_NONE = 'none';

    /**
     * @param list<string> $responseTypesSupported
     * @param list<string> $grantTypesSupported
     * @param list<string> $codeChallengeMethodsSupported
     * @param list<string> $tokenEndpointAuthMethodsSupported
     * @param list<string> $scopesSupported
     */
    public function __construct(
        #[Serialize]
        public string $issuer,
        #[Serialize(serializedName: 'authorization_endpoint')]
        public string $authorizationEndpoint,
        #[Serialize(serializedName: 'token_endpoint')]
        public string $tokenEndpoint,
        #[Serialize(serializedName: 'response_types_supported')]
        public array $responseTypesSupported = [self::RESPONSE_TYPE_CODE],
        #[Serialize(serializedName: 'grant_types_supported')]
        public array $grantTypesSupported = [
            self::GRANT_TYPE_AUTHORIZATION_CODE,
            self::GRANT_TYPE_REFRESH_TOKEN,
        ],
        #[Serialize(serializedName: 'code_challenge_methods_supported')]
        public array $codeChallengeMethodsSupported = [self::CODE_CHALLENGE_METHOD_S256],
        #[Serialize(serializedName: 'token_endpoint_auth_methods_supported')]
        public array $tokenEndpointAuthMethodsSupported = [self::TOKEN_ENDPOINT_AUTH_METHOD_NONE],
        #[Serialize(serializedName: 'scopes_supported')]
        public array $scopesSupported = [AbstractMcpOAuthGrant::SCOPE],
        #[Serialize(serializedName: 'client_id_metadata_document_supported')]
        public bool $clientIdMetadataDocumentSupported = true,
        #[Serialize(serializedName: 'authorization_response_iss_parameter_supported')]
        public bool $authorizationResponseIssParameterSupported = true,
        #[Serialize(serializedName: 'registration_endpoint')]
        public ?string $registrationEndpoint = null,
    ) {
    }
}
