<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use Throwable;

final class McpOAuthPageException extends McpOAuthException
{
    public function __construct(
        public readonly McpOAuthPageError $pageError,
        ?Throwable $previous = null,
    ) {
        parent::__construct(message: $pageError->toString(), previous: $previous);
    }
}
