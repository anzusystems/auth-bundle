<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

final readonly class ApiAlertRuleSwitch
{
    public function __construct(
        public bool $default,
        public bool $editable,
    ) {
    }
}
