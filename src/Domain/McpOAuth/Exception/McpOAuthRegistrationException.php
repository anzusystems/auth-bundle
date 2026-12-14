<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use Throwable;

final class McpOAuthRegistrationException extends McpOAuthException
{
    public function __construct(
        public readonly string $error,
        ?Throwable $previous = null,
    ) {
        parent::__construct(message: $error, previous: $previous);
    }

    public function getDescription(): string
    {
        return match ($this->error) {
            self::ERROR_INVALID_REDIRECT_URI => 'The redirect_uris are missing, empty or not a list of strings, or one of them is not allowed.',
            default => 'The body is not a JSON object of at most 5120 bytes, a field has a wrong type, or grant_types or response_types miss the authorization code flow.',
        };
    }
}
