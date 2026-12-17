<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlert;
use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlertRuleSetting;
use AnzuSystems\AuthBundle\Tests\Data\Entity\McpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\Data\Entity\PersonalAccessToken;
use AnzuSystems\AuthBundle\Tests\Data\Entity\User;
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
            'token_hash_key' => env('AUTH_TOKEN_HASH_KEY'),
            'token_format' => env('AUTH_TOKEN_FORMAT'),
        ],
        'mcp_oauth' => [
            'enabled' => true,
            'entity_class' => McpOAuthGrant::class,
            'issuer' => McpOAuthTestConfiguration::ISSUER,
            'resource_route' => McpOAuthTestConfiguration::RESOURCE_ROUTE,
            'resource_name' => McpOAuthTestConfiguration::RESOURCE_NAME,
            'consent_url' => McpOAuthTestConfiguration::CONSENT_URL,
            'redis_service_id' => McpOAuthTestConfiguration::REDIS_SERVICE_ID,
            'rate_limiter' => McpOAuthTestConfiguration::RATE_LIMITER_SERVICE_ID,
            'auth_failure_log_rate_limiter' => McpOAuthTestConfiguration::AUTH_FAILURE_LOG_RATE_LIMITER_SERVICE_ID,
            'auth_failure_log_connection_rate_limiter' => McpOAuthTestConfiguration::AUTH_FAILURE_LOG_CONNECTION_RATE_LIMITER_SERVICE_ID,
            'client_metadata' => [
                'allowed_hosts' => env(McpOAuthTestConfiguration::ALLOWED_HOSTS_ENV)->csv(),
                'cache_pool' => McpOAuthTestConfiguration::CLIENT_METADATA_CACHE_POOL,
                'http_client' => McpOAuthTestConfiguration::CLIENT_METADATA_HTTP_CLIENT,
            ],
            'leaked_token' => [
                'github' => [
                    'http_client' => McpOAuthTestConfiguration::GITHUB_KEYS_HTTP_CLIENT,
                    'cache_pool' => McpOAuthTestConfiguration::GITHUB_KEYS_CACHE_POOL,
                ],
            ],
            'registration' => [
                'enabled' => true,
                'clients' => [
                    [
                        'client_id' => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
                        'client_name' => McpOAuthTestConfiguration::REGISTRATION_CLIENT_NAME,
                        'redirect_uri_prefix' => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI_PREFIX,
                        'rotate_refresh_token' => false,
                    ],
                    [
                        'client_id' => McpOAuthTestConfiguration::REGISTRATION_ROTATING_CLIENT_ID,
                        'client_name' => McpOAuthTestConfiguration::REGISTRATION_ROTATING_CLIENT_NAME,
                        'redirect_uri_prefix' => McpOAuthTestConfiguration::REGISTRATION_ROTATING_REDIRECT_URI_PREFIX,
                    ],
                ],
            ],
        ],
        'api_alert' => [
            'enabled' => true,
            'entity_class' => ApiAlert::class,
            'rule_setting_entity_class' => ApiAlertRuleSetting::class,
            'protected_roles' => [User::ROLE_SUPER_ADMIN],
            'history_cache_pool' => McpOAuthTestConfiguration::API_ALERT_HISTORY_CACHE_POOL,
        ],
    ],
];
