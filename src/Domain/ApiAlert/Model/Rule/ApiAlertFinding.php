<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use DateTimeImmutable;

final readonly class ApiAlertFinding
{
    private const int REVOCATIONS = 1;

    /**
     * @param list<ApiAlertComparison> $comparisons
     * @param ApiAlertSeverity|null $severity null takes the base severity of the rule definition
     */
    public function __construct(
        public McpConnection $connection,
        public ?DateTimeImmutable $hour,
        public array $comparisons,
        public ?ApiAlertSeverity $severity = null,
    ) {
    }

    /**
     * @param list<ApiAlertComparison> $comparisons
     */
    public static function createForHour(
        ApiAlertConnectionActivity $activity,
        ApiAlertWindowHour $hour,
        array $comparisons,
        ?ApiAlertSeverity $raisedSeverity = null,
    ): self {
        return new self(connection: $activity->connection, hour: $hour->hour, comparisons: $comparisons, severity: $raisedSeverity);
    }

    public static function createFromRevocation(McpConnectionRevocation $revocation, string $metric): self
    {
        return new self(
            connection: $revocation->connection,
            hour: null,
            comparisons: [new ApiAlertComparison(metric: $metric, observed: self::REVOCATIONS, baseline: null, threshold: self::REVOCATIONS)],
        );
    }
}
