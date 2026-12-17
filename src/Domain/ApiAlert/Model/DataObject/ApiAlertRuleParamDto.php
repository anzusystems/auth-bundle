<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertParamUnit;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class ApiAlertRuleParamDto
{
    public function __construct(
        #[Serialize]
        public string $name,
        #[Serialize]
        public int $value,
        #[Serialize]
        public int $default,
        #[Serialize]
        public int $min,
        #[Serialize]
        public int $max,
        #[Serialize]
        public ApiAlertParamUnit $unit,
        #[Serialize]
        public ?string $greaterThan,
    ) {
    }
}
