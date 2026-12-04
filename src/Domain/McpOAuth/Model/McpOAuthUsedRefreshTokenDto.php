<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;

final readonly class McpOAuthUsedRefreshTokenDto
{
    public function __construct(
        #[Serialize]
        public int $grantId,
        #[Serialize]
        public DateTimeImmutable $rotatedAt,
    ) {
    }
}
