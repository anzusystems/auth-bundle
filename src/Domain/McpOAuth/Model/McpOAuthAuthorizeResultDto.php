<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

final readonly class McpOAuthAuthorizeResultDto
{
    public function __construct(
        public string $requestId,
        public string $browserBinding,
    ) {
    }
}
