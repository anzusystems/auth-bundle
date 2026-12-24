<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertResolution: string implements EnumInterface
{
    use BaseEnumTrait;

    case Ok = 'ok';
    case Disconnected = 'disconnected';
    case AutoDisconnected = 'autoDisconnected';

    public const Default = self::Ok;
}
