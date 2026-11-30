<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class McpOAuthTokenException extends McpOAuthException
{
    public function __construct(
        public readonly string $error,
        ?Throwable $previous = null,
    ) {
        parent::__construct(message: $error, previous: $previous);
    }

    public function getStatusCode(): int
    {
        return match ($this->error) {
            self::ERROR_TEMPORARILY_UNAVAILABLE => Response::HTTP_SERVICE_UNAVAILABLE,
            self::ERROR_SERVER_ERROR => Response::HTTP_INTERNAL_SERVER_ERROR,
            default => Response::HTTP_BAD_REQUEST,
        };
    }

    public function getDescription(): string
    {
        return match ($this->error) {
            self::ERROR_INVALID_REQUEST => 'A required parameter is missing, repeated or malformed, or the body is not form encoded.',
            self::ERROR_INVALID_GRANT => 'The code or refresh token is unknown, used, expired or revoked, or it was issued to another client or redirect URI.',
            self::ERROR_INVALID_TARGET => 'The resource is not the MCP endpoint of this server.',
            self::ERROR_UNSUPPORTED_GRANT_TYPE => 'Only the authorization_code and refresh_token grant types are supported.',
            self::ERROR_TEMPORARILY_UNAVAILABLE => 'The server cannot issue tokens now. Try again later.',
            default => 'The server failed to issue tokens.',
        };
    }
}
