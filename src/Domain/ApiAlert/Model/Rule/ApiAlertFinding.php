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
     */
    public function __construct(
        public McpConnection $connection,
        public ApiAlertSeverity $severity,
        public ?DateTimeImmutable $hour,
        public array $comparisons,
    ) {
    }

    public static function createFromRevocation(McpConnectionRevocation $revocation, string $metric): self
    {
        return new self(
            connection: $revocation->connection,
            severity: ApiAlertSeverity::High,
            hour: null,
            comparisons: [new ApiAlertComparison(metric: $metric, observed: self::REVOCATIONS, baseline: null, threshold: self::REVOCATIONS)],
        );
    }
}
