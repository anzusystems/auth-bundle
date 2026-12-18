<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Factory;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Log\Resolver\UserAgentFamilyResolver;
use LogicException;

final readonly class ApiAlertWindowHourFactory
{
    private const string CONTEXT_ID_SEPARATOR = ',';

    public function __construct(
        private UserAgentFamilyResolver $userAgentFamilyResolver,
    ) {
    }

    /**
     * @param non-empty-list<ApiLogHourlyGroup> $groups the groups of one connection and hour, one per operation
     */
    public function createFromGroups(array $groups): ApiAlertWindowHour
    {
        usort($groups, static fn (ApiLogHourlyGroup $first, ApiLogHourlyGroup $second): int => $second->lastAt <=> $first->lastAt);
        $newest = $groups[0];
        $credential = $newest->credential ?? throw new LogicException('An API alert window hour needs a group with a credential.');

        return new ApiAlertWindowHour(
            hour: $newest->hour,
            calls: $this->sum($groups, static fn (ApiLogHourlyGroup $group): int => $group->toolCalls),
            operationCalls: $this->sumOperationCalls($groups),
            responseBytes: $this->sum($groups, static fn (ApiLogHourlyGroup $group): int => $group->responseBytesSum),
            denied: $this->sum($groups, static fn (ApiLogHourlyGroup $group): int => $group->denied),
            limited: $this->sum($groups, static fn (ApiLogHourlyGroup $group): int => $group->limited),
            failureReasons: $this->sumByValue($groups, static fn (ApiLogHourlyGroup $group): array => $group->failureReasons),
            countries: $this->collectValues($groups, static fn (ApiLogHourlyGroup $group): array => $group->countries),
            asns: $this->collectAsns($groups),
            userAgentFamilies: $this->collectUserAgentFamilies($groups),
            ips: $this->collectIps($groups),
            contextIds: $this->collectContextIds($groups),
            credentialName: $credential->name,
            credentialClientId: $credential->clientId,
            lastAt: $newest->lastAt,
        );
    }

    /**
     * @param list<ApiLogHourlyGroup> $groups
     * @param callable(ApiLogHourlyGroup): int $getCount
     */
    private function sum(array $groups, callable $getCount): int
    {
        return array_map($getCount, $groups) |> array_sum(...);
    }

    /**
     * @param list<ApiLogHourlyGroup> $groups
     *
     * @return array<string, int>
     */
    private function sumOperationCalls(array $groups): array
    {
        $calls = [];
        foreach ($groups as $group) {
            if (is_string($group->operation) && $group->toolCalls > 0) {
                $calls[$group->operation] = ($calls[$group->operation] ?? 0) + $group->toolCalls;
            }
        }

        return $calls;
    }

    /**
     * The value null is counted under the empty text.
     *
     * @param list<ApiLogHourlyGroup> $groups
     * @param callable(ApiLogHourlyGroup): list<ApiLogValueCount> $getValueCounts
     *
     * @return array<string, int>
     */
    private function sumByValue(array $groups, callable $getValueCounts): array
    {
        $counts = [];
        foreach (array_merge(...array_map($getValueCounts, $groups)) as $valueCount) {
            $value = (string) $valueCount->value;
            $counts[$value] = ($counts[$value] ?? 0) + $valueCount->count;
        }

        return $counts;
    }

    /**
     * @param list<ApiLogHourlyGroup> $groups
     * @param callable(ApiLogHourlyGroup): list<ApiLogValueCount> $getValueCounts
     *
     * @return list<string|null> the distinct values, the highest summed count first, the same counts by the value
     */
    private function collectValues(array $groups, callable $getValueCounts): array
    {
        $counts = $this->sumByValue($groups, $getValueCounts);
        ksort($counts, SORT_STRING);
        arsort($counts);

        return array_map(
            static fn (int|string $value): ?string => StringHelper::isEmpty((string) $value) ? null : (string) $value,
            array_keys($counts),
        );
    }

    /**
     * @param list<ApiLogHourlyGroup> $groups
     *
     * @return list<int|null>
     */
    private function collectAsns(array $groups): array
    {
        return array_map(
            static fn (?string $asn): ?int => is_string($asn) ? (int) $asn : null,
            $this->collectValues($groups, static fn (ApiLogHourlyGroup $group): array => $group->asns),
        );
    }

    /**
     * @param list<ApiLogHourlyGroup> $groups
     *
     * @return list<string>
     */
    private function collectUserAgentFamilies(array $groups): array
    {
        $userAgents = array_merge(...array_map(static fn (ApiLogHourlyGroup $group): array => $group->userAgents, $groups));

        return array_map(
            static fn (ApiLogValueCount $family): string => (string) $family->value,
            $this->userAgentFamilyResolver->resolveFamilyCounts($userAgents),
        );
    }

    /**
     * @param list<ApiLogHourlyGroup> $groups
     *
     * @return list<string>
     */
    private function collectIps(array $groups): array
    {
        return array_filter(
            $this->collectValues($groups, static fn (ApiLogHourlyGroup $group): array => $group->ips),
            is_string(...),
        ) |> array_values(...);
    }

    /**
     * The admin filters the calls of an alert by context IDs joined with a comma, so an ID with a comma is left out.
     *
     * @param list<ApiLogHourlyGroup> $groups
     *
     * @return list<string>
     */
    private function collectContextIds(array $groups): array
    {
        $contextIds = array_merge(...array_map(static fn (ApiLogHourlyGroup $group): array => $group->contextIds, $groups));

        return array_filter(
            array_unique($contextIds),
            static fn (string $contextId): bool => false === str_contains($contextId, self::CONTEXT_ID_SEPARATOR),
        ) |> array_values(...);
    }
}
