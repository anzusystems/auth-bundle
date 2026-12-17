<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class GithubSecretScanningKeyDto
{
    #[Serialize(serializedName: 'key_identifier')]
    public string $keyIdentifier = '';

    #[Serialize]
    public string $key = '';
}
