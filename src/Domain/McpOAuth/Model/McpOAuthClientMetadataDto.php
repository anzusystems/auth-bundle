<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class McpOAuthClientMetadataDto
{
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
}
