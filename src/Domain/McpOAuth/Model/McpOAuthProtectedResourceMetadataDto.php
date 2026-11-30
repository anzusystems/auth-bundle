<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpOAuthProtectedResourceMetadataDto
{
    public const string BEARER_METHOD_HEADER = 'header';

    /**
     * @param list<string> $authorizationServers
     * @param list<string> $scopesSupported
     * @param list<string> $bearerMethodsSupported
     */
    public function __construct(
        #[Serialize]
        public string $resource,
        #[Serialize(serializedName: 'authorization_servers')]
        public array $authorizationServers,
        #[Serialize(serializedName: 'resource_name')]
        public string $resourceName,
        #[Serialize(serializedName: 'scopes_supported')]
        public array $scopesSupported = [AbstractMcpOAuthGrant::SCOPE],
        #[Serialize(serializedName: 'bearer_methods_supported')]
        public array $bearerMethodsSupported = [self::BEARER_METHOD_HEADER],
    ) {
    }
}
