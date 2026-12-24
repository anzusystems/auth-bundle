<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertParamUnit;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum TestNewCountryParam: string implements ApiAlertParamInterface, EnumInterface
{
    use BaseEnumTrait;

    case MinNewCountries = 'minNewCountries';

    public const Default = self::MinNewCountries;

    public function getDefinition(): ApiAlertParamDefinition
    {
        return match ($this) {
            self::MinNewCountries => new ApiAlertParamDefinition(default: 1, min: 1, max: 5, unit: ApiAlertParamUnit::Count),
        };
    }
}
