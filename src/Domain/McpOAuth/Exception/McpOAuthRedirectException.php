<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use Throwable;

final class McpOAuthRedirectException extends McpOAuthException
{
    public function __construct(
        public readonly string $error,
        public readonly string $redirectUri,
        public readonly ?string $state,
        ?Throwable $previous = null,
    ) {
        parent::__construct(message: $error, previous: $previous);
    }
}
