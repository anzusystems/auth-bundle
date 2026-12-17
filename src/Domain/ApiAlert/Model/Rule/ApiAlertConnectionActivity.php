<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHour;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use DateTimeImmutable;

final readonly class ApiAlertConnectionActivity
{
    private const float PERCENTILE = 0.95;
    private const int LAST_DAY_HOURS = 24;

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

    /**
     * @return list<ApiUsageConnectionHour> the history and window hours of [until − 23 h, until], the oldest first
     */
    public function findLastDayHours(DateTimeImmutable $until): array
    {
        $from = $until->modify(sprintf('-%d hours', self::LAST_DAY_HOURS - 1));
        $windowHours = array_map(
            static fn (ApiAlertWindowHour $hour): ApiUsageConnectionHour => new ApiUsageConnectionHour(
                hour: $hour->hour,
                calls: $hour->calls,
                operationCalls: $hour->operationCalls,
                limited: $hour->limited,
            ),
            $this->windowHours,
        );
        $hours = array_filter(
            [...$this->historyHours, ...$windowHours],
            static fn (ApiUsageConnectionHour $hour): bool => $hour->hour >= $from && $hour->hour <= $until,
        ) |> array_values(...);
        usort($hours, static fn (ApiUsageConnectionHour $first, ApiUsageConnectionHour $second): int => $first->hour <=> $second->hour);

        return $hours;
    }

    /**
     * @return list<string|null>
     */
    public function findNewCountries(ApiAlertWindowHour $hour): array
    {
        return array_filter(
            $hour->countries,
            fn (?string $country): bool => false === in_array(needle: $country, haystack: $this->knownCountries, strict: true),
        ) |> array_values(...);
    }

    /**
     * @return list<int|null>
     */
    public function findNewAsns(ApiAlertWindowHour $hour): array
    {
        return array_filter(
            $hour->asns,
            fn (?int $asn): bool => false === in_array(needle: $asn, haystack: $this->knownAsns, strict: true),
        ) |> array_values(...);
    }

    /**
     * @return list<string>
     */
    public function findNewUserAgentFamilies(ApiAlertWindowHour $hour): array
    {
        return array_filter(
            $hour->userAgentFamilies,
            fn (string $family): bool => false === in_array(needle: $family, haystack: $this->knownUserAgentFamilies, strict: true),
        ) |> array_values(...);
    }

    /**
     * @param list<int> $historyValues one value per history hour
     */
    public function resolveBaseline(array $historyValues, int $min, int $multiplier): ApiAlertBaseline
    {
        if ($this->learning) {
            return new ApiAlertBaseline(p95: null, threshold: $min);
        }
        $p95 = $this->resolveP95($historyValues);

        return new ApiAlertBaseline(p95: $p95, threshold: max($min, $multiplier * ($p95 ?? 0)));
    }

    /**
     * Nearest-rank percentile of the hours with a value: idle hours would pull the usual load down to zero.
     *
     * @param list<int> $values
     */
    private function resolveP95(array $values): ?int
    {
        $activeValues = array_filter($values, static fn (int $value): bool => $value > 0) |> array_values(...);
        if (empty($activeValues)) {
            return null;
        }
        sort($activeValues);

        return $activeValues[(int) ceil(self::PERCENTILE * count($activeValues)) - 1];
    }
}
