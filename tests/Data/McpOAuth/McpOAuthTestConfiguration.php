<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\McpOAuth;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;

final class McpOAuthTestConfiguration
{
    public const string ALLOWED_HOSTS_ENV = 'TEST_MCP_OAUTH_ALLOWED_CLIENT_HOSTS';
    public const string MCP_HOST = 'mcp.localhost';
    public const string ISSUER = 'https://' . self::MCP_HOST;
    public const string RESOURCE_ROUTE = 'test_mcp_endpoint';
    public const string RESOURCE_PATH = '/mcp';
    public const string RESOURCE = self::ISSUER . self::RESOURCE_PATH;
    public const string OTHER_RESOURCE = self::ISSUER . '/other';
    public const string RESOURCE_NAME = 'Example';
    public const string CONSENT_URL_PREFIX = 'https://admin.localhost/mcp-oauth/authorize/';
    public const string CONSENT_URL = self::CONSENT_URL_PREFIX . McpOAuthConfiguration::CONSENT_URL_REQUEST_ID_PLACEHOLDER;
    public const string REDIS_SERVICE_ID = 'TestMcpOAuthRedis';
    public const string REDIS_PREFIX = 'authbundle_test_';
    public const string CLIENT_METADATA_CACHE_POOL = 'test.mcp_oauth_client_metadata.cache';
    public const string CLIENT_METADATA_HTTP_CLIENT = 'test.mcp_oauth_client_metadata_client';
    public const string RATE_LIMITER_SERVICE_ID = 'test.mcp_oauth_rate_limiter';
    public const int RATE_LIMIT = 50;
}
