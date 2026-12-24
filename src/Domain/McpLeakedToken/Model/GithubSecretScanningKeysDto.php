<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class GithubSecretScanningKeysDto
{
    /**
     * @var list<GithubSecretScanningKeyDto>
     */
    #[Serialize(serializedName: 'public_keys', type: GithubSecretScanningKeyDto::class)]
    public array $publicKeys = [];
}
