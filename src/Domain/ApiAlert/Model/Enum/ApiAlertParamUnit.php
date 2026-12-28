<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertParamUnit: string implements EnumInterface
{
    use BaseEnumTrait;

    case Count = 'count';
    case Multiplier = 'multiplier';
    case Megabytes = 'megabytes';
    case Hours = 'hours';
    case Percent = 'percent';

    public const Default = self::Count;
}
