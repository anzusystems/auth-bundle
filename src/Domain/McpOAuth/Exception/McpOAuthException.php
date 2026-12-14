<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use AnzuSystems\Contracts\Exception\AnzuException;

abstract class McpOAuthException extends AnzuException
{
    public const string ERROR_INVALID_REQUEST = 'invalid_request';
    public const string ERROR_INVALID_GRANT = 'invalid_grant';
    public const string ERROR_INVALID_TARGET = 'invalid_target';
    public const string ERROR_UNSUPPORTED_GRANT_TYPE = 'unsupported_grant_type';
    public const string ERROR_UNSUPPORTED_RESPONSE_TYPE = 'unsupported_response_type';
    public const string ERROR_ACCESS_DENIED = 'access_denied';
    public const string ERROR_TEMPORARILY_UNAVAILABLE = 'temporarily_unavailable';
    public const string ERROR_SERVER_ERROR = 'server_error';
    public const string ERROR_INVALID_REDIRECT_URI = 'invalid_redirect_uri';
    public const string ERROR_INVALID_CLIENT_METADATA = 'invalid_client_metadata';
}
