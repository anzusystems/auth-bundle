<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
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
            self::ERROR_INVALID_REDIRECT_URI => 'The redirect_uris are missing or not a list, none of them is a redirect URI of a registered client, or they belong to two clients.',
            default => sprintf(
                'The Content-Type does not start with application/json, the body is not a JSON object of at most %d bytes, a field has a wrong type, or grant_types or response_types miss the authorization code flow.',
                McpOAuthClientMetadataDto::MAX_DOCUMENT_BYTES,
            ),
        };
    }
}
