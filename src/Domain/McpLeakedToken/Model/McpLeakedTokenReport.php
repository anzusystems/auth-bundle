<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model;

final readonly class McpLeakedTokenReport
{
    public const string FIELD_TOKEN = 'token';
    public const string FIELD_SOURCE = 'source';
    public const string FIELD_URL = 'url';
    public const int TOKEN_MAX_LENGTH = 512;
    public const int SOURCE_MAX_LENGTH = 64;
    public const int URL_MAX_LENGTH = 2_048;
    public const int PUBLIC_CONTENT_MAX_BYTES = 8_192;
    public const int GITHUB_CONTENT_MAX_BYTES = 1_048_576;

    public function __construct(
        public string $token,
        public ?string $source = null,
        public ?string $url = null,
    ) {
    }
}
