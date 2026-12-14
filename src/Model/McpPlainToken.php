<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;

final readonly class McpPlainToken
{
    public function __construct(
        public McpTokenKind $kind,
        public string $value,
        public string $secret,
        public ?string $selector = null,
    ) {
    }

    public function isLegacy(): bool
    {
        return null === $this->selector;
    }
}
