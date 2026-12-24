<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

final readonly class ApiAlertRuleChange
{
    public function __construct(
        public string $name,
        public int|bool $old,
        public int|bool $new,
    ) {
    }
}
