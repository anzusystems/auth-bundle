<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

final class McpOAuthRateLimitException extends McpOAuthException
{
    public const string DESCRIPTION = 'Too many requests from this address. Try again later.';

    public function __construct(
        public readonly int $retryAfterSeconds,
    ) {
        parent::__construct(self::DESCRIPTION);
    }
}
