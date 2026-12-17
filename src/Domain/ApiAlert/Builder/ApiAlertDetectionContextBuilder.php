<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Builder;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertClientConnectionCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertHistoryHour;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertHistoryResolver;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Finder\ApiUsageHourlyFinder;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHistory;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHour;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Log\Resolver\UserAgentFamilyResolver;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use LogicException;

final readonly class ApiAlertDetectionContextBuilder
{
    private const string CONTEXT_ID_SEPARATOR = ',';

    public function __construct(
        private ApiUsageHourlyFinder $finder,
        private ApiAlertHistoryResolver $historyResolver,
        private UserAgentFamilyResolver $userAgentFamilyResolver,
        private int $historyDays,
        private int $learningDays,
    ) {
    }

    /**
     * @param Collection<int, ApiLogHourlyGroup> $groups all groups of the channel with a connection
     */
    public function buildClientConnectionCounts(Collection $groups): ApiAlertClientConnectionCounts
    {
        $clientKeys = [];
        $connectionKeysByCountKey = [];
        foreach ($groups as $group) {
            $credential = $group->credential;
            if (false === $credential instanceof ApiLogCredential) {
                continue;
            }
            $connectionKey = $credential->getKey();
            $clientKey = ApiAlertClientConnectionCounts::createClientKey(credentialType: $credential->type, credentialName: $credential->name);
            $clientKeys[$connectionKey] = $clientKey;
            foreach ($group->asns as $asn) {
                $countKey = ApiAlertClientConnectionCounts::createCountKey(
                    clientKey: $clientKey,
                    hour: $group->hour,
                    asn: $this->normalizeAsn($asn->value),
                );
                $connectionKeysByCountKey[$countKey][$connectionKey] = true;
            }
        }

        return new ApiAlertClientConnectionCounts(
            clientKeys: $clientKeys,
            counts: array_map(count(...), $connectionKeysByCountKey),
        );
    }

    /**
     * @param Collection<int, ApiLogHourlyGroup> $groups the groups of one batch
     * @param array<string, ApiAlertConnection> $connections
     * @param list<string> $historyOperations
     */
    public function build(
        ApiLogChannel $channel,
        DateTimeImmutable $windowFrom,
        DateTimeImmutable $windowUntil,
        Collection $groups,
        array $connections,
        ApiAlertClientConnectionCounts $clientConnectionCounts,
        array $historyOperations,
    ): ApiAlertDetectionContext {
        $historyFrom = $windowFrom->modify(sprintf('-%d days', $this->historyDays));
        $groupsByHour = [];
        foreach ($groups as $group) {
            $connectionKey = $group->credential?->getKey();
            if (null === $connectionKey || false === isset($connections[$connectionKey])) {
                continue;
            }
            $groupsByHour[$connectionKey][$group->hour->getTimestamp()][] = $group;
        }
        /** @var Collection<int, ApiLogCredential> $credentials */
        $credentials = new ArrayCollection();
        foreach (array_keys($groupsByHour) as $connectionKey) {
            $credentials->add(ApiLogCredential::createFromConnection($connections[$connectionKey]->connection));
        }
        $histories = $this->historyResolver->resolveHistories(
            channel: $channel,
            windowFrom: $windowFrom,
            historyFrom: $historyFrom,
            credentials: $credentials,
            operations: $historyOperations,
        );
        $firstHours = $credentials->isEmpty() ? [] : $this->finder->findFirstHours(channel: $channel, credentials: $credentials);
        $learningFrom = $windowFrom->modify(sprintf('-%d days', $this->learningDays));
        $activities = [];
        foreach ($groupsByHour as $connectionKey => $hourGroups) {
            ksort($hourGroups);
            $firstHour = $firstHours[$connectionKey] ?? $windowFrom;
            $activities[$connectionKey] = $this->buildActivity(
                connection: $connections[$connectionKey],
                firstHour: $firstHour,
                learning: $firstHour > $learningFrom,
                windowHours: array_map($this->buildWindowHour(...), array_values($hourGroups)),
                history: $histories->get($connectionKey),
            );
        }

        return new ApiAlertDetectionContext(
            channel: $channel,
            windowFrom: $windowFrom,
            windowUntil: $windowUntil,
            historyFrom: $historyFrom,
            connections: $activities,
            clientConnectionCounts: $clientConnectionCounts,
        );
    }

    /**
     * @param list<ApiAlertWindowHour> $windowHours
     */
    private function buildActivity(
        ApiAlertConnection $connection,
        DateTimeImmutable $firstHour,
        bool $learning,
        array $windowHours,
        ?ApiUsageConnectionHistory $history,
    ): ApiAlertConnectionActivity {
        return new ApiAlertConnectionActivity(
            connection: $connection->connection,
            ownerId: $connection->ownerId,
            ownerProtected: $connection->ownerProtected,
            revoked: $connection->revoked,
            connectionType: $connection->connectionType,
            firstHour: $firstHour,
            learning: $learning,
            windowHours: $windowHours,
            historyHours: array_map(
                static fn (ApiUsageConnectionHour $hour): ApiAlertHistoryHour => new ApiAlertHistoryHour(
                    hour: $hour->hour,
                    calls: $hour->calls,
                    operationCalls: $hour->operationCalls,
                    limited: $hour->limited,
                ),
                $history->hours ?? [],
            ),
            knownCountries: $history->countries ?? [],
            knownAsns: $history->asns ?? [],
            knownUserAgentFamilies: $history->userAgentFamilies ?? [],
        );
    }

    /**
     * @param non-empty-list<ApiLogHourlyGroup> $groups the groups of one connection and hour
     */
    private function buildWindowHour(array $groups): ApiAlertWindowHour
    {
        usort($groups, static fn (ApiLogHourlyGroup $first, ApiLogHourlyGroup $second): int => $second->lastAt <=> $first->lastAt);
        $newest = $groups[0];
        $credential = $newest->credential ?? throw new LogicException('An API alert window hour needs a group with a credential.');
        $calls = 0;
        $responseBytes = 0;
        $denied = 0;
        $limited = 0;
        $operationCalls = [];
        $failureReasons = [];
        $countries = [];
        $asns = [];
        $userAgentFamilies = [];
        $ips = [];
        $contextIds = [];
        foreach ($groups as $group) {
            $calls += $group->toolCalls;
            $responseBytes += $group->responseBytesSum;
            $denied += $group->denied;
            $limited += $group->limited;
            if (is_string($group->operation) && $group->toolCalls > 0) {
                $operationCalls[$group->operation] = ($operationCalls[$group->operation] ?? 0) + $group->toolCalls;
            }
            foreach ($group->failureReasons as $failureReason) {
                $reason = (string) $failureReason->value;
                $failureReasons[$reason] = ($failureReasons[$reason] ?? 0) + $failureReason->count;
            }
            foreach ($group->countries as $country) {
                $countries[] = new ApiLogValueCount(value: null === $country->value ? null : (string) $country->value, count: $country->count);
            }
            foreach ($group->asns as $asn) {
                $asns[] = new ApiLogValueCount(value: $this->normalizeAsn($asn->value), count: $asn->count);
            }
            foreach ($group->userAgents as $userAgent) {
                $family = $this->userAgentFamilyResolver->resolve(null === $userAgent->value ? null : (string) $userAgent->value);
                $userAgentFamilies[] = new ApiLogValueCount(value: $family, count: $userAgent->count);
            }
            foreach ($group->ips as $ip) {
                if (is_string($ip->value)) {
                    $ips[] = $ip;
                }
            }
            foreach ($group->contextIds as $contextId) {
                if (false === str_contains($contextId, self::CONTEXT_ID_SEPARATOR)) {
                    $contextIds[$contextId] = $contextId;
                }
            }
        }

        /** @var list<string|null> $countryValues */
        $countryValues = $this->sortByCount($countries);
        /** @var list<int|null> $asnValues */
        $asnValues = $this->sortByCount($asns);
        /** @var list<string> $userAgentFamilyValues */
        $userAgentFamilyValues = $this->sortByCount($userAgentFamilies);
        /** @var list<string> $ipValues */
        $ipValues = $this->sortByCount($ips) |> (static fn (array $values): array => array_slice($values, 0, ApiAlertEvidence::IPS_LIMIT));

        return new ApiAlertWindowHour(
            hour: $newest->hour,
            calls: $calls,
            operationCalls: $operationCalls,
            responseBytes: $responseBytes,
            denied: $denied,
            limited: $limited,
            failureReasons: $failureReasons,
            countries: $countryValues,
            asns: $asnValues,
            userAgentFamilies: $userAgentFamilyValues,
            ips: $ipValues,
            contextIds: array_slice(array_values($contextIds), 0, ApiAlertEvidence::CONTEXT_IDS_LIMIT),
            credentialName: $credential->name,
            credentialClientId: $credential->clientId,
            lastAt: $newest->lastAt,
        );
    }

    /**
     * @param list<ApiLogValueCount> $valueCounts
     *
     * @return list<int|string|null> the distinct values, the highest summed count first
     */
    private function sortByCount(array $valueCounts): array
    {
        $values = [];
        $counts = [];
        foreach ($valueCounts as $valueCount) {
            $key = get_debug_type($valueCount->value) . ':' . $valueCount->value;
            $values[$key] = $valueCount->value;
            $counts[$key] = ($counts[$key] ?? 0) + $valueCount->count;
        }
        arsort($counts);

        return array_map(
            static fn (int|string $key): int|string|null => $values[$key],
            array_keys($counts),
        );
    }

    private function normalizeAsn(int|string|null $asn): ?int
    {
        if (null === $asn) {
            return null;
        }

        return (int) $asn;
    }
}
