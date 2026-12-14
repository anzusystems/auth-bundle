<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum McpTokenFormat: string implements EnumInterface
{
    use BaseEnumTrait;

    case Old = 'old';
    case New = 'new';

    public const Default = self::New;
}
