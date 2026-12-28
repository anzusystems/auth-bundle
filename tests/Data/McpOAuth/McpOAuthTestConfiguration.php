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
    public const string OTHER_RESOURCE_PATH = '/other';
    public const string OTHER_RESOURCE = self::ISSUER . self::OTHER_RESOURCE_PATH;
    public const string RESOURCE_NAME = 'Example';
    public const string EXT_PATH_PREFIX = '/ext/';
    public const string EXT_PARAMETER_IDENTIFIER = 'identifier';
    public const string EXT_AUTHENTICATOR_SERVICE_ID = 'test.ext_personal_access_token_authenticator';
    public const string AUTHORIZE_PATH = '/oauth/authorize';
    public const string AUTHORIZE_COMPLETE_PATH = self::AUTHORIZE_PATH . '/complete';
    public const string TOKEN_PATH = '/oauth/token';
    public const string REGISTER_PATH = '/oauth/register';
    public const string LEAKED_TOKENS_PATH = '/api/mcp/leaked-tokens';
    public const string GITHUB_LEAKED_TOKENS_PATH = self::LEAKED_TOKENS_PATH . '/github';
    public const string AUTHORIZE_URI = self::ISSUER . self::AUTHORIZE_PATH;
    public const string TOKEN_URI = self::ISSUER . self::TOKEN_PATH;
    public const string REGISTER_URI = self::ISSUER . self::REGISTER_PATH;
    public const string REGISTRATION_CLIENT_ID = 'example-app';
    public const string REGISTRATION_CLIENT_NAME = 'Example App';
    public const string REGISTRATION_REDIRECT_URI_PREFIX = 'https://redirect.example.com/r/app-';
    public const string REGISTRATION_REDIRECT_URI = self::REGISTRATION_REDIRECT_URI_PREFIX . '0123456789abcdef';
    public const string REGISTRATION_ROTATING_CLIENT_ID = 'example-rotating-app';
    public const string REGISTRATION_ROTATING_CLIENT_NAME = 'Example Rotating App';
    public const string REGISTRATION_ROTATING_REDIRECT_URI_PREFIX = 'https://redirect.example.com/r/rotating-app-';
    public const string REGISTRATION_ROTATING_REDIRECT_URI = self::REGISTRATION_ROTATING_REDIRECT_URI_PREFIX . '0123456789abcdef';
    public const string DISABLED_REGISTRATION_CLIENT_ID = 'example-disabled-registration-app';
    public const string DISABLED_REGISTRATION_CLIENT_NAME = 'Example Disabled Registration App';
    public const string DISABLED_REGISTRATION_REDIRECT_URI_PREFIX = 'https://redirect.example.com/r/disabled-registration-app-';
    public const string DISABLED_REGISTRATION_REDIRECT_URI = self::DISABLED_REGISTRATION_REDIRECT_URI_PREFIX . '0123456789abcdef';
    public const string CONSENT_URL_PREFIX = 'https://admin.localhost/mcp-oauth/authorize/';
    public const string CONSENT_URL = self::CONSENT_URL_PREFIX . McpOAuthConfiguration::CONSENT_URL_REQUEST_ID_PLACEHOLDER;
    public const string REDIS_SERVICE_ID = 'TestMcpOAuthRedis';
    public const string REDIS_PREFIX = 'authbundle_test_';
    public const string CLIENT_METADATA_CACHE_POOL = 'test.mcp_oauth_client_metadata.cache';
    public const string CLIENT_METADATA_HTTP_CLIENT = 'test.mcp_oauth_client_metadata_client';
    public const string RATE_LIMITER_SERVICE_ID = 'test.mcp_oauth_rate_limiter';
    public const int RATE_LIMIT = 50;
    public const string REJECTED_LOG_RATE_LIMITER_SERVICE_ID = 'test.api_log_rejected_rate_limiter';
    public const int REJECTED_LOG_RATE_LIMIT = 10;
    public const string GITHUB_KEYS_CACHE_POOL = 'test.mcp_leaked_token_github.cache';
    public const string GITHUB_KEYS_HTTP_CLIENT = 'test.mcp_leaked_token_github_client';
    public const string API_ALERT_HISTORY_CACHE_POOL = 'test.api_alert_history.cache';
    public const string CODE_VERIFIER = 'example-code-verifier-0123456789-abcdefghijklmnop';
    public const string UNKNOWN_SECRET = '0000000000000000000000000000000000000000000000000000000000000000';
    public const string UNKNOWN_SELECTOR = '0000000000000000';
    public const string ONE_HOUR_AGO = '-1 hour';
    public const string GRANT_TABLE = 'mcp_oauth_grant';
    public const string PERSONAL_ACCESS_TOKEN_TABLE = 'personal_access_token';
    public const string PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT = 'expires_at';
    public const string PERSONAL_ACCESS_TOKEN_COLUMN_CREATED_AT = 'created_at';
    public const string PERSONAL_ACCESS_TOKEN_COLUMN_REPLACED_AT = 'replaced_at';
    public const string PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT = 'revoked_at';
    public const string GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT = 'access_token_expires_at';
    public const string GRANT_COLUMN_ACCESS_TOKEN_HASH = 'access_token_hash';
    public const string GRANT_COLUMN_EXPIRES_AT = 'expires_at';
    public const string GRANT_COLUMN_LAST_USED_AT = 'last_used_at';
    public const string GRANT_COLUMN_LOCKING_VERSION = 'locking_version';
    public const string GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT = 'refresh_token_expires_at';
    public const string GRANT_COLUMN_REFRESH_TOKEN_HASH = 'refresh_token_hash';
    public const string GRANT_COLUMN_REDIRECT_URI_LOOPBACK = 'redirect_uri_loopback';
    public const string GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT = 'refresh_token_rotated_at';
    public const string GRANT_COLUMN_RESOURCE = 'resource';
    public const string GRANT_COLUMN_REVOKED_AT = 'revoked_at';
    public const string GRANT_COLUMN_SELECTOR = 'selector';
    public const string GRANT_COLUMN_USER_ID = 'user_id';
    public const string ALERT_TABLE = 'api_alert';
    public const string ALERT_COLUMN_LOCKING_VERSION = 'locking_version';
    public const string ALERT_COLUMN_RESOLUTION = 'resolution';
    public const string ALERT_COLUMN_STATUS = 'status';

    public static function createCodeChallenge(string $codeVerifier): string
    {
        return hash(algo: 'sha256', data: $codeVerifier, binary: true)
            |> base64_encode(...)
            |> (static fn (string $encoded): string => strtr(string: $encoded, from: '+/', to: '-_'))
            |> (static fn (string $encoded): string => rtrim($encoded, '='));
    }
}
