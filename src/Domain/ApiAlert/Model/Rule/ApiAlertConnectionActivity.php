<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHour;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use DateTimeImmutable;

final readonly class ApiAlertConnectionActivity
{
    /**
     * @param list<ApiAlertWindowHour> $windowHours
     * @param list<ApiUsageConnectionHour> $historyHours
     * @param list<string|null> $knownCountries
     * @param list<int|null> $knownAsns
     * @param list<string> $knownUserAgentFamilies
     */
    public function __construct(
        public McpConnection $connection,
        public bool $ownerProtected,
        public ?ApiAlertConnectionType $connectionType,
        public DateTimeImmutable $firstHour,
        public bool $learning,
        public array $windowHours,
        public array $historyHours,
        public array $knownCountries,
        public array $knownAsns,
        public array $knownUserAgentFamilies,
    ) {
    }
}
