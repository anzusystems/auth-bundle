<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AnzuSystems\AuthBundle\Tests\Data\Entity\McpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\Data\Entity\PersonalAccessToken;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;

return [
    'anzu_systems_auth' => [
        'cookie' => [
            'secure' => false,
        ],
        'jwt' => [
            'audience' => 'example-audience',
            'public_cert' => env('AUTH_JWT_PUBLIC_CERT')->base64(),
            'private_cert' => env('AUTH_JWT_PRIVATE_CERT')->base64(),
        ],
        'personal_access_token' => [
            'enabled' => true,
            'entity_class' => PersonalAccessToken::class,
        ],
        'mcp_oauth' => [
            'enabled' => true,
            'entity_class' => McpOAuthGrant::class,
            'issuer' => McpOAuthTestConfiguration::ISSUER,
            'resource_route' => McpOAuthTestConfiguration::RESOURCE_ROUTE,
            'resource_name' => McpOAuthTestConfiguration::RESOURCE_NAME,
            'consent_url' => McpOAuthTestConfiguration::CONSENT_URL,
            'redis_service_id' => McpOAuthTestConfiguration::REDIS_SERVICE_ID,
            'client_metadata' => [
                'allowed_hosts' => McpOAuthClientMetadataMockClientCallback::ALLOWED_HOSTS,
                'cache_pool' => McpOAuthTestConfiguration::CLIENT_METADATA_CACHE_POOL,
                'http_client' => McpOAuthTestConfiguration::CLIENT_METADATA_HTTP_CLIENT,
            ],
        ],
    ],
];
