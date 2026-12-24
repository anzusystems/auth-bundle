<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum TestApiAlertMetric: string implements EnumInterface
{
    use BaseEnumTrait;

    case CallsPerHour = 'callsPerHour';
    case NewCountries = 'newCountries';
    case InvalidSecretIps = 'invalidSecretIps';

    public const Default = self::CallsPerHour;
}
