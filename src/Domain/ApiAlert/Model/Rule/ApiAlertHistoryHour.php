<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use DateTimeImmutable;

final readonly class ApiAlertHistoryHour
{
    /**
     * @param array<string, int> $operationCalls
     */
    public function __construct(
        public DateTimeImmutable $hour,
        public int $calls,
        public array $operationCalls,
        public int $limited,
    ) {
    }
}
