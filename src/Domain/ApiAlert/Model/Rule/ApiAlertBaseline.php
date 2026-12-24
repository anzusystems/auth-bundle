<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

final readonly class ApiAlertBaseline
{
    public function __construct(
        public ?int $p95,
        public int $threshold,
    ) {
    }
}
