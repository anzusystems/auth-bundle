<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertRuleSettingManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertListedValues;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\AbstractApiAlertFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthGrantFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlert;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\ApiUsage\ApiUsageAnomalyDetectorInterface;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Factory\ApiUsageHourlyFactory;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageProcessedHours;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Util\ResourceLocker;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Order;
use Doctrine\DBAL\Connection;

trait ApiAlertTestTrait
{
    protected const string ALERT_OPERATION = TestCallVolumeRule::HISTORY_OPERATION;
    protected const string OTHER_OPERATION = 'example_write';
    protected const string BATCH_ASN = '13335';
    protected const string COUNTRY = 'SK';
    protected const string OTHER_COUNTRY = 'DE';
    protected const string IP_FORMAT = '192.0.2.%d';
    protected const int FINDING_CALLS = 12;
    protected const int HISTORY_DAYS = 30;
    protected const string SERIALIZER_DATE_FORMAT = 'Y-m-d\TH:i:s.u\Z';
    protected const string EVIDENCE_COMPARISONS = 'comparisons';
    protected const string EVIDENCE_METRIC = 'metric';
    protected const string EVIDENCE_VALUES = 'values';
    protected const string EVIDENCE_OBSERVED = 'observed';
    protected const string EVIDENCE_OBSERVED_CUT = 'observedCut';
    protected const string EVIDENCE_LEAK = 'leak';
    protected const string EVIDENCE_PENDING_VALUES = 'pendingValues';
    protected const string EVIDENCE_PENDING_VALUES_CUT = 'pendingValuesCut';
    protected const string EVIDENCE_CONFIRMED_VALUES = 'confirmedValues';

    /**
     * @param list<ApiLogValueCount> $countries
     * @param list<ApiLogValueCount> $asns
     * @param list<ApiLogValueCount> $ips
     * @param list<ApiLogValueCount> $invalidSecretIps
     * @param list<ApiLogValueCount> $userAgents
     * @param list<ApiLogValueCount> $failureReasons
     * @param list<string> $contextIds
     */
    protected function createGroup(
        ?McpConnection $connection,
        DateTimeImmutable $hour,
        int $toolCalls = self::FINDING_CALLS,
        ?string $operation = self::ALERT_OPERATION,
        ?DateTimeImmutable $lastAt = null,
        ?string $credentialName = null,
        array $countries = [],
        array $asns = [],
        array $ips = [],
        array $invalidSecretIps = [],
        array $userAgents = [],
        array $failureReasons = [],
        array $contextIds = [],
        int $responseBytesSum = 0,
        int $denied = 0,
        int $limited = 0,
        ApiLogChannel $channel = ApiLogChannel::Mcp,
    ): ApiLogHourlyGroup {
        return new ApiLogHourlyGroup(
            hour: $hour,
            channel: $channel,
            subject: null,
            credential: null === $connection ? null : new ApiLogCredential(
                type: $connection->authMethod,
                id: $connection->id,
                name: $credentialName ?? $connection->clientName,
                clientId: $connection->clientId,
            ),
            operation: $operation,
            userId: null,
            client: null,
            lastAt: $lastAt ?? $hour->modify('+30 minutes'),
            toolCalls: $toolCalls,
            writes: 0,
            confirmations: 0,
            errors: 0,
            denied: $denied,
            limited: $limited,
            durationMsSum: 0,
            durationMsMax: 0,
            responseBytesSum: $responseBytesSum,
            failureReasons: $failureReasons,
            contextIds: $contextIds,
            distinctIps: count($ips),
            ips: $ips,
            invalidSecretIps: $invalidSecretIps,
            countries: $countries,
            asns: $asns,
            userAgents: $userAgents,
        );
    }

    protected function insertHourly(ApiLogHourlyGroup ...$groups): void
    {
        $entityManager = $this->getEntityManager();
        foreach (self::getContainer()->get(ApiUsageHourlyFactory::class)->createFromGroups(new ArrayCollection($groups)) as $row) {
            $entityManager->persist($row);
        }
        $entityManager->flush();
    }

    protected function detectProcessedHours(DateTimeImmutable $from, DateTimeImmutable $until, ApiLogHourlyGroup ...$groups): void
    {
        self::getContainer()->get(ApiUsageAnomalyDetectorInterface::class)->detect(new ApiUsageProcessedHours(
            from: $from,
            until: $until,
            groups: new ArrayCollection(array_values($groups)),
        ));
    }

    /**
     * @param list<ApiAlertListedValues> $pendingValues
     * @param list<ApiAlertListedValues> $confirmedValues
     */
    protected function createAlert(
        McpConnection $connection,
        int $userId = UserFixtures::TOKEN_MANAGER_ID,
        string $rule = TestCallVolumeRule::CODE,
        ApiAlertStatus $status = ApiAlertStatus::Open,
        ?ApiAlertResolution $resolution = null,
        ApiAlertSeverity $severity = ApiAlertSeverity::Medium,
        ?DateTimeImmutable $lastSeenAt = null,
        ?DateTimeImmutable $resolvedAt = null,
        ?DateTimeImmutable $ownerNotifiedAt = null,
        ?DateTimeImmutable $ownerConfirmedAt = null,
        ApiLogChannel $channel = ApiLogChannel::Mcp,
        ?string $credentialName = null,
        array $pendingValues = [],
        array $confirmedValues = [],
    ): AbstractApiAlert {
        $seenAt = $lastSeenAt ?? AnzuApp::date();
        $evidence = new ApiAlertEvidence(
            hour: $seenAt,
            connectionType: null,
            comparisons: [],
            params: [],
            historyDays: self::HISTORY_DAYS,
            pendingValues: $pendingValues,
            confirmedValues: $confirmedValues,
        );
        $alert = new ApiAlert()
            ->setRule($rule)
            ->setSeverity($severity)
            ->setStatus($status)
            ->setResolution($resolution)
            ->setChannel($channel)
            ->setUser($this->getUser($userId))
            ->setCredentialType($connection->authMethod)
            ->setCredentialId($connection->id)
            ->setCredentialName($credentialName ?? $connection->clientName)
            ->setCredentialClientId($connection->clientId)
            ->setFirstSeenAt($seenAt)
            ->setLastSeenAt($seenAt)
            ->setResolvedAt($resolvedAt)
            ->setOwnerNotifiedAt($ownerNotifiedAt)
            ->setOwnerConfirmedAt($ownerConfirmedAt)
            ->setEvidence(self::getContainer()->get(Serializer::class)->toArray($evidence))
        ;

        return self::getContainer()->get(ApiAlertManager::class)->create($alert);
    }

    /**
     * Another process changes only the stored row, the loaded alert keeps its version.
     *
     * @param array<string, string> $columns
     */
    protected function changeStoredAlert(AbstractApiAlert $alert, array $columns = []): void
    {
        $this->getDbalConnection()->update(
            table: McpOAuthTestConfiguration::ALERT_TABLE,
            data: [...$columns, McpOAuthTestConfiguration::ALERT_COLUMN_LOCKING_VERSION => $alert->getLockingVersion() + 1],
            criteria: ['id' => $alert->getId()],
        );
    }

    /**
     * @param array<string, int> $params
     */
    protected function createRuleSetting(
        string $rule = TestCallVolumeRule::CODE,
        array $params = [],
        bool $ownerNotify = false,
        bool $autoDisconnect = false,
    ): AbstractApiAlertRuleSetting {
        return self::getContainer()->get(ApiAlertRuleSettingManager::class)->create(
            channel: ApiLogChannel::Mcp,
            rule: $rule,
            params: $params,
            ownerNotify: $ownerNotify,
            autoDisconnect: $autoDisconnect,
        );
    }

    /**
     * @return list<ApiLogHourlyGroup>
     */
    protected function createBatchGroups(int $count, DateTimeImmutable $hour): array
    {
        $groups = [];
        for ($index = 0; $index < $count; ++$index) {
            $groups[] = $this->createGroup(
                connection: $this->createPersonalAccessTokenConnection(),
                hour: $hour,
                asns: [new ApiLogValueCount(value: self::BATCH_ASN, count: self::FINDING_CALLS)],
            );
        }

        return $groups;
    }

    protected function createPersonalAccessTokenConnection(int $userId = UserFixtures::TOKEN_MANAGER_ID): McpConnection
    {
        return $this->createToken($userId)->personalAccessToken->getMcpConnection();
    }

    protected function createGrant(
        int $userId = UserFixtures::TOKEN_MANAGER_ID,
        string $redirectUri = McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI,
    ): AbstractMcpOAuthGrant {
        $grant = self::getContainer()->get(McpOAuthGrantFactory::class)->createFromCode(
            code: new McpOAuthCodeDto(
                clientId: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
                clientName: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME,
                redirectUri: $redirectUri,
                codeChallenge: '',
                resource: McpOAuthTestConfiguration::RESOURCE,
                userId: $userId,
                tools: new McpOAuthConsentDto(),
            ),
            user: $this->getUser($userId),
            selector: random_bytes(McpTokenUtil::SELECTOR_BYTES) |> bin2hex(...),
            refreshTokenHash: random_bytes(32) |> bin2hex(...),
            accessTokenHash: null,
        );

        return self::getContainer()->get(McpOAuthGrantManager::class)->create($grant);
    }

    /**
     * @return list<AbstractApiAlert>
     */
    protected function findAlerts(McpConnection $connection): array
    {
        $this->getEntityManager()->clear();

        return self::getContainer()->get(ApiAlertRepository::class)->findBy(
            criteria: ['credentialType' => $connection->authMethod, 'credentialId' => $connection->id],
            orderBy: ['id' => Order::Ascending->value],
        );
    }

    protected function findAlert(McpConnection $connection): AbstractApiAlert
    {
        $alerts = $this->findAlerts($connection);
        self::assertCount(1, $alerts);

        return $alerts[0];
    }

    /**
     * @template T of AbstractApiAlertFilterDto
     *
     * @param array<string, mixed> $query
     * @param class-string<T> $filterClass
     *
     * @return T
     */
    protected function deserialize(array $query, string $filterClass): AbstractApiAlertFilterDto
    {
        $filter = self::getContainer()->get(Serializer::class)->fromArray($query, $filterClass);
        self::assertInstanceOf($filterClass, $filter);

        return $filter;
    }

    protected function getDbalConnection(): Connection
    {
        return self::getContainer()->get('doctrine.dbal.default_connection');
    }

    protected function getAlertNotifier(): RecordingApiAlertNotifier
    {
        return self::getContainer()->get(RecordingApiAlertNotifier::class);
    }

    /**
     * The kernel resets the services when a request follows another one, which would disarm a test double armed before
     * it; booting the booted kernel runs that reset now.
     */
    protected function resetServicesBeforeArming(): void
    {
        self::$kernel?->boot();
    }

    protected function releaseUsageLock(): void
    {
        self::getContainer()->get(ResourceLocker::class)->unlockAll();
    }

    protected function createWindowHour(): DateTimeImmutable
    {
        return AnzuApp::date()->setTime(hour: (int) AnzuApp::date()->format('G'), minute: 0)->modify('-1 hour');
    }

    /**
     * @return array{alertId: int|null, rule: string, severity: string, credentialType: string, credentialId: int}
     */
    protected function createAlertLogContext(
        ?int $alertId,
        McpConnection $connection,
        ApiAlertSeverity $severity,
        string $rule = TestCallVolumeRule::CODE,
    ): array {
        return [
            'alertId' => $alertId,
            'rule' => $rule,
            'severity' => $severity->value,
            'credentialType' => $connection->authMethod->value,
            'credentialId' => $connection->id,
        ];
    }
}
