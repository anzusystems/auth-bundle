<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpOAuthErrorResponseDto
{
    public function __construct(
        #[Serialize]
        public string $error,
        #[Serialize(serializedName: 'error_description')]
        public string $errorDescription,
    ) {
    }
}
