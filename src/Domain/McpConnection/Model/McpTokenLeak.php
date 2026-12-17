<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Model;

use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpTokenLeak
{
    public function __construct(
        #[Serialize]
        public McpLeakedTokenOrigin $origin,
        #[Serialize]
        public McpTokenKind $tokenKind,
        #[Serialize]
        public ?string $source = null,
        #[Serialize]
        public ?string $url = null,
    ) {
    }

    /**
     * @return array{origin: string, source: string|null, url: string|null, tokenKind: string}
     */
    public function toArray(): array
    {
        return [
            'origin' => $this->origin->value,
            'source' => $this->source,
            'url' => $this->url,
            'tokenKind' => $this->tokenKind->value,
        ];
    }
}
