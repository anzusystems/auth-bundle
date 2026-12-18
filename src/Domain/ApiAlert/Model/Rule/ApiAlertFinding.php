<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;

final readonly class ApiAlertFinding
{
    private const int REVOCATIONS = 1;

    /**
     * @param list<ApiAlertComparison> $comparisons
     * @param ApiAlertSeverity|null $severity null takes the base severity of the rule definition
     */
    public function __construct(
        public ?ApiAlertWindowHour $windowHour,
        public array $comparisons,
        public ?ApiAlertSeverity $severity = null,
    ) {
    }

    /**
     * @param list<ApiAlertComparison> $comparisons
     */
    public static function createForHour(
        ApiAlertWindowHour $hour,
        array $comparisons,
        ?ApiAlertSeverity $raisedSeverity = null,
    ): self {
        return new self(windowHour: $hour, comparisons: $comparisons, severity: $raisedSeverity);
    }

    public static function createForRevocation(string $metric): self
    {
        return new self(
            windowHour: null,
            comparisons: [new ApiAlertComparison(metric: $metric, observed: self::REVOCATIONS, baseline: null, threshold: self::REVOCATIONS)],
        );
    }
}
