<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Builder;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertWindowHourFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertClientConnectionCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertHistoryResolver;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Finder\ApiUsageHourlyFinder;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHistory;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;

final readonly class ApiAlertDetectionContextBuilder
{
    public function __construct(
        private ApiUsageHourlyFinder $finder,
        private ApiAlertHistoryResolver $historyResolver,
        private ApiAlertWindowHourFactory $windowHourFactory,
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
        $connectionKeys = [];
        foreach ($groups as $group) {
            $credential = $group->credential;
            if (false === $credential instanceof ApiLogCredential) {
                continue;
            }
            $connectionKey = $credential->getKey();
            $clientKey = ApiLogCredential::createClientKey(type: $credential->type, name: $credential->name);
            $clientKeys[$connectionKey] = $clientKey;
            foreach ($group->asns as $asn) {
                $connectionKeys[$clientKey][$group->hour->getTimestamp()][(string) $asn->value][$connectionKey] = true;
            }
        }

        return new ApiAlertClientConnectionCounts(clientKeys: $clientKeys, connectionKeys: $connectionKeys);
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
                windowHours: array_map($this->windowHourFactory->createFromGroups(...), array_values($hourGroups)),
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
            ownerProtected: $connection->ownerProtected,
            connectionType: $connection->connectionType,
            firstHour: $firstHour,
            learning: $learning,
            windowHours: $windowHours,
            historyHours: $history->hours ?? [],
            knownCountries: $history->countries ?? [],
            knownAsns: $history->asns ?? [],
            knownUserAgentFamilies: $history->userAgentFamilies ?? [],
        );
    }
}
