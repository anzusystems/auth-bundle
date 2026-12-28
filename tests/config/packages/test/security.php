<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AnzuSystems\AuthBundle\Security\Authentication\JwtAuthentication;
use AnzuSystems\AuthBundle\Security\Authentication\McpOAuthAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\AuthenticationFailureHandler;
use AnzuSystems\AuthBundle\Security\AuthenticationSuccessHandler;
use AnzuSystems\AuthBundle\Tests\Data\Entity\User;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;

return [
    'security' => [
        'password_hashers' => [
            User::class => 'plaintext',
        ],
        'providers' => [
            'user_by_id' => [
                'entity' => [
                    'class' => User::class,
                    'property' => 'id',
                ],
            ],
            'user_by_email' => [
                'entity' => [
                    'class' => User::class,
                    'property' => 'email',
                ],
            ],
        ],
        'firewalls' => [
            'auth' => [
                'pattern' => '^/auth/',
                'stateless' => true,
                'provider' => 'user_by_email',
                'json_login' => [
                    'check_path' => 'auth_login',
                    'success_handler' => AuthenticationSuccessHandler::class,
                    'failure_handler' => AuthenticationFailureHandler::class,
                ],
            ],
            'mcp_oauth' => [
                'pattern' => ['^/oauth/', '^/\.well-known/oauth-'],
                'security' => false,
            ],
            'token_api' => [
                'pattern' => '^/token-api/',
                'stateless' => true,
                'provider' => 'user_by_id',
                'entry_point' => PersonalAccessTokenAuthenticator::class,
                'custom_authenticators' => [PersonalAccessTokenAuthenticator::class, McpOAuthAccessTokenAuthenticator::class],
            ],
            // Not ^/mcp: that would also take /mcp-oauth-grant and /mcp-oauth-authorization-request.
            'mcp' => [
                'pattern' => '^/mcp$',
                'stateless' => true,
                'provider' => 'user_by_id',
                'entry_point' => McpOAuthAccessTokenAuthenticator::class,
                'custom_authenticators' => [McpOAuthAccessTokenAuthenticator::class, PersonalAccessTokenAuthenticator::class],
            ],
            'mcp_leaked_tokens' => [
                'pattern' => '^/api/mcp/leaked-tokens',
                'security' => false,
                'stateless' => true,
            ],
            'ext' => [
                'pattern' => '^' . McpOAuthTestConfiguration::EXT_PATH_PREFIX,
                'stateless' => true,
                'provider' => 'user_by_id',
                'entry_point' => McpOAuthTestConfiguration::EXT_AUTHENTICATOR_SERVICE_ID,
                'custom_authenticators' => [McpOAuthTestConfiguration::EXT_AUTHENTICATOR_SERVICE_ID],
            ],
            'main' => [
                'stateless' => true,
                'provider' => 'user_by_id',
                'custom_authenticators' => [JwtAuthentication::class],
            ],
        ],
        // The entry point alone does not require a login, and the admin routes of a host sit behind such a rule.
        'access_control' => [
            ['path' => '^/mcp$', 'roles' => 'IS_AUTHENTICATED_FULLY'],
            ['path' => '^' . McpOAuthTestConfiguration::EXT_PATH_PREFIX, 'roles' => 'IS_AUTHENTICATED_FULLY'],
            ['path' => '^/(token-api/)?mcp-oauth-', 'roles' => 'IS_AUTHENTICATED_FULLY'],
            ['path' => '^/(token-api/)?personal-access-token', 'roles' => 'IS_AUTHENTICATED_FULLY'],
        ],
    ],
];
