<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertState: string implements EnumInterface
{
    use BaseEnumTrait;

    case Open = 'open';
    case OwnerConfirmed = 'ownerConfirmed';
    case Ok = 'ok';
    case Disconnected = 'disconnected';
    case AutoDisconnected = 'autoDisconnected';

    public const Default = self::Open;

    public static function createFromResolution(?ApiAlertResolution $resolution, bool $ownerConfirmed): self
    {
        return match ($resolution) {
            ApiAlertResolution::Ok => self::Ok,
            ApiAlertResolution::Disconnected => self::Disconnected,
            ApiAlertResolution::AutoDisconnected => self::AutoDisconnected,
            null => $ownerConfirmed ? self::OwnerConfirmed : self::Open,
        };
    }

    public function getResolution(): ?ApiAlertResolution
    {
        return match ($this) {
            self::Open, self::OwnerConfirmed => null,
            self::Ok => ApiAlertResolution::Ok,
            self::Disconnected => ApiAlertResolution::Disconnected,
            self::AutoDisconnected => ApiAlertResolution::AutoDisconnected,
        };
    }
}
