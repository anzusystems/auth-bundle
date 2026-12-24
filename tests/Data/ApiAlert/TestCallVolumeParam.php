<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertParamUnit;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum TestCallVolumeParam: string implements ApiAlertParamInterface, EnumInterface
{
    use BaseEnumTrait;

    case MinCalls = 'minCalls';
    case HighFromCalls = 'highFromCalls';

    public const Default = self::MinCalls;
    public const int MIN_CALLS = 10;
    public const int HIGH_FROM_CALLS = 50;

    public function getDefinition(): ApiAlertParamDefinition
    {
        return match ($this) {
            self::MinCalls => new ApiAlertParamDefinition(default: self::MIN_CALLS, min: 1, max: 1_000, unit: ApiAlertParamUnit::Count),
            self::HighFromCalls => new ApiAlertParamDefinition(
                default: self::HIGH_FROM_CALLS,
                min: 2,
                max: 5_000,
                unit: ApiAlertParamUnit::Count,
                greaterThan: self::MinCalls,
            ),
        };
    }
}
