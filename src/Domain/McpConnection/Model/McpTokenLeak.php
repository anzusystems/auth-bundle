<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Model;

use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpTokenLeak
{
    public const string PARAM_ORIGIN = 'origin';
    public const string PARAM_SOURCE = 'source';
    public const string PARAM_URL = 'url';
    public const string PARAM_TOKEN_KIND = 'tokenKind';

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
     * @return array{self::PARAM_ORIGIN: string, self::PARAM_SOURCE: string|null, self::PARAM_URL: string|null, self::PARAM_TOKEN_KIND: string}
     */
    public function toArray(): array
    {
        return [
            self::PARAM_ORIGIN => $this->origin->value,
            self::PARAM_SOURCE => $this->source,
            self::PARAM_URL => $this->url,
            self::PARAM_TOKEN_KIND => $this->tokenKind->value,
        ];
    }
}
