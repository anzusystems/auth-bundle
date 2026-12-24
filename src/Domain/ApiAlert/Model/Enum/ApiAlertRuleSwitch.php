<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertRuleSwitch: string implements EnumInterface
{
    use BaseEnumTrait;

    case On = 'on';
    case Off = 'off';
    case Optional = 'optional';

    public const Default = self::Off;

    public function isOnByDefault(): bool
    {
        return $this->is(self::On);
    }

    public function isEditable(): bool
    {
        return $this->is(self::Optional);
    }
}
