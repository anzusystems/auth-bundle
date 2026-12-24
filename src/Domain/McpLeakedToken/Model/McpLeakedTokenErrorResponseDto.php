<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpLeakedTokenErrorResponseDto
{
    public function __construct(
        #[Serialize]
        public string $error,
    ) {
    }
}
