<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertStatus: string implements EnumInterface
{
    use BaseEnumTrait;

    case Open = 'open';
    case Resolved = 'resolved';

    public const Default = self::Open;
}
