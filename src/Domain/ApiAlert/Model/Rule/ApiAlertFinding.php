<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use DateTimeImmutable;

final readonly class ApiAlertFinding
{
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
}
