<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum McpLeakedTokenOrigin: string implements EnumInterface
{
    use BaseEnumTrait;

    case Github = 'github';
    case Public = 'public';

    public const Default = self::Public;
}
