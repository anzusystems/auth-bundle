<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model;

use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;

final readonly class GithubSecretScanningKeysRecordDto
{
    /**
     * @param list<GithubSecretScanningKeyDto> $publicKeys
     */
    public function __construct(
        #[Serialize]
        public DateTimeImmutable $fetchedAt,
        #[Serialize(type: GithubSecretScanningKeyDto::class)]
        public array $publicKeys,
        #[Serialize]
        public bool $fetchFailed,
    ) {
    }

    public function findKey(string $keyIdentifier): ?string
    {
        return array_find(
            $this->publicKeys,
            static fn (GithubSecretScanningKeyDto $publicKey): bool => StringHelper::isSame($publicKey->keyIdentifier, $keyIdentifier),
        )?->key;
    }
}
