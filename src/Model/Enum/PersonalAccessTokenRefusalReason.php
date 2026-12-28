<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum PersonalAccessTokenRefusalReason: string implements EnumInterface
{
    use BaseEnumTrait;

    case ActiveLimit = 'activeLimit';
    case Revoked = 'revoked';
    case Replaced = 'replaced';

    public const Default = self::ActiveLimit;
}
