<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertConnectionType: string implements EnumInterface
{
    use BaseEnumTrait;

    case Local = 'local';
    case Hosted = 'hosted';

    public const Default = self::Local;

    public static function createFromRedirectUriLoopback(?bool $loopback): ?self
    {
        return match ($loopback) {
            true => self::Local,
            false => self::Hosted,
            null => null,
        };
    }
}
