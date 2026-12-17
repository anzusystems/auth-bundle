<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertParamUnit;

final readonly class ApiAlertParamDefinition
{
    public function __construct(
        public int $default,
        public int $min,
        public int $max,
        public ApiAlertParamUnit $unit,
        public ?ApiAlertParamInterface $greaterThan = null,
    ) {
    }
}
