<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Dispatcher\ApiAlertEventDispatcher;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertDetectionFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Event\ApiAlertAutoDisconnectedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertEscalatedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertOwnerNotifiedEvent;
use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeParam;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Facade\ApiUsageProcessFacade;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Util\ResourceLocker;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\LockInterface;
use Symfony\Component\Lock\Store\RedisStore;

final class ApiAlertDetectionTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;

    private const string DETECTED_NAME = 'Detected name';
    private const string KNOWN_COUNTRY = 'SK';
    private const string NEW_COUNTRY = 'CZ';
    private const string APP_REDIS_SERVICE_ID = 'TestRedis';
    private const int HIGH_CALLS = 60;

    private ?LockInterface $foreignLock = null;

    protected function tearDown(): void
    {
        $this->foreignLock?->release();
        $this->foreignLock = null;
        $this->releaseUsageLock();

        parent::tearDown();
    }

    public function testFindingCreatesAnOpenAlert(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $lastAt = $hour->modify('+25 minutes');

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour,
            lastAt: $lastAt,
            credentialName: self::DETECTED_NAME,
            countries: $this->createValueCounts(array_map(static fn (int $index): string => sprintf('C%d', $index), range(1, 12))),
            ips: $this->createValueCounts(array_map(static fn (int $index): string => sprintf('192.0.2.%d', $index), range(1, 12))),
            userAgents: $this->createValueCounts(array_map(static fn (int $index): string => sprintf('Agent%d/1.0', $index), range(1, 7))),
            contextIds: array_map(static fn (int $index): string => sprintf('context-%d', $index), range(1, 7)),
        ));

        $alert = $this->findAlert($connection);
        self::assertSame(TestCallVolumeRule::CODE, $alert->getRule());
        self::assertSame(ApiAlertStatus::Open, $alert->getStatus());
        self::assertSame(ApiAlertSeverity::Medium, $alert->getSeverity());
        self::assertSame(1, $alert->getOccurrences());
        self::assertEquals($lastAt, $alert->getFirstSeenAt());
        self::assertEquals($lastAt, $alert->getLastSeenAt());
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $alert->getUser()->getId());
        self::assertSame(self::DETECTED_NAME, $alert->getCredentialName());
        self::assertSame(AnzuApp::getUserIdConsole(), $alert->getCreatedBy()->getId());
        $evidence = $alert->getEvidence();
        self::assertNotNull($evidence['hour']);
        self::assertSame(self::HISTORY_DAYS, $evidence['historyDays']);
        self::assertSame('local', $evidence['connectionType']);
        self::assertEquals(
            [['metric' => TestApiAlertMetric::CallsPerHour->value, 'observed' => self::FINDING_CALLS, 'baseline' => null, 'threshold' => TestCallVolumeParam::MIN_CALLS]],
            $evidence['comparisons'],
        );
        self::assertSame(
            [TestCallVolumeParam::MinCalls->value => TestCallVolumeParam::MIN_CALLS, TestCallVolumeParam::HighFromCalls->value => TestCallVolumeParam::HIGH_FROM_CALLS],
            $evidence['params'],
        );
        self::assertCount(ApiAlertEvidence::IPS_LIMIT, $evidence['ips']);
        self::assertCount(ApiAlertEvidence::COUNTRIES_LIMIT, $evidence['countries']);
        self::assertCount(ApiAlertEvidence::USER_AGENT_FAMILIES_LIMIT, $evidence['userAgentFamilies']);
        self::assertCount(ApiAlertEvidence::CONTEXT_IDS_LIMIT, $evidence['contextIds']);
        self::assertSame([], $evidence['relatedRules']);
        self::assertSame([], $this->getRecordedEvents(ApiAlertEscalatedEvent::class));
        self::assertSame([], $this->getRecordedEvents(ApiAlertOwnerNotifiedEvent::class));
        self::assertSame([], $this->getRecordedEvents(ApiAlertAutoDisconnectedEvent::class));
    }

    #[DataProvider('lifecycleDataProvider')]
    public function testAlertLifecycle(
        int $firstCalls,
        string $secondHourOffset,
        int $secondCalls,
        ApiAlertSeverity $expectedSeverity,
        int $expectedOccurrences,
        bool $expectedWrite,
        int $expectedFirstRunEscalations,
        int $expectedSecondRunEscalations,
    ): void {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->detect($this->createGroup(connection: $connection, hour: $hour, toolCalls: $firstCalls, lastAt: $hour->modify('+10 minutes')));
        $first = $this->findAlert($connection);
        self::assertCount($expectedFirstRunEscalations, $this->getRecordedEvents(ApiAlertEscalatedEvent::class));
        $secondHour = $hour->modify($secondHourOffset);
        $secondLastAt = $secondHour->modify('+40 minutes');

        $this->detect($this->createGroup(connection: $connection, hour: $secondHour, toolCalls: $secondCalls, lastAt: $secondLastAt));

        $alert = $this->findAlert($connection);
        self::assertSame($expectedSeverity, $alert->getSeverity());
        self::assertSame($expectedOccurrences, $alert->getOccurrences());
        self::assertCount($expectedFirstRunEscalations + $expectedSecondRunEscalations, $this->getRecordedEvents(ApiAlertEscalatedEvent::class));
        $this->assertLoggedMessageCount($expectedFirstRunEscalations + $expectedSecondRunEscalations, Level::Warning, ApiAlertEventDispatcher::LOG_MESSAGE_ESCALATED);
        if ($expectedWrite) {
            self::assertGreaterThan($first->getLockingVersion(), $alert->getLockingVersion());
            self::assertEquals($secondLastAt, $alert->getLastSeenAt());
            self::assertNotEquals($first->getEvidence(), $alert->getEvidence());

            return;
        }
        self::assertSame($first->getLockingVersion(), $alert->getLockingVersion());
        self::assertEquals($first->getLastSeenAt(), $alert->getLastSeenAt());
        self::assertSame($first->getEvidence(), $alert->getEvidence());
    }

    /**
     * @return iterable<string, array{
     *     firstCalls: int,
     *     secondHourOffset: string,
     *     secondCalls: int,
     *     expectedSeverity: ApiAlertSeverity,
     *     expectedOccurrences: int,
     *     expectedWrite: bool,
     *     expectedFirstRunEscalations: int,
     *     expectedSecondRunEscalations: int,
     * }>
     */
    public static function lifecycleDataProvider(): iterable
    {
        $row = [
            'firstCalls' => self::FINDING_CALLS,
            'secondHourOffset' => '+0 hours',
            'secondCalls' => self::FINDING_CALLS + 1,
            'expectedSeverity' => ApiAlertSeverity::Medium,
            'expectedOccurrences' => 1,
            'expectedWrite' => false,
            'expectedFirstRunEscalations' => 0,
            'expectedSecondRunEscalations' => 0,
        ];

        yield 'same hour with a later last call and the same severity' => $row;
        yield 'same hour with a higher severity' => [
            ...$row,
            'secondCalls' => self::HIGH_CALLS,
            'expectedSeverity' => ApiAlertSeverity::High,
            'expectedWrite' => true,
            'expectedSecondRunEscalations' => 1,
        ];
        yield 'newer hour' => [...$row, 'secondHourOffset' => '+1 hour', 'expectedOccurrences' => 2, 'expectedWrite' => true];
        yield 'older hour' => [...$row, 'secondHourOffset' => '-1 hour'];
        yield 'medium, then high' => [
            ...$row,
            'secondHourOffset' => '+1 hour',
            'secondCalls' => self::HIGH_CALLS,
            'expectedSeverity' => ApiAlertSeverity::High,
            'expectedOccurrences' => 2,
            'expectedWrite' => true,
            'expectedSecondRunEscalations' => 1,
        ];
        yield 'high, then medium' => [
            ...$row,
            'firstCalls' => self::HIGH_CALLS,
            'secondHourOffset' => '+1 hour',
            'expectedSeverity' => ApiAlertSeverity::High,
            'expectedOccurrences' => 2,
            'expectedWrite' => true,
            'expectedFirstRunEscalations' => 1,
        ];
        yield 'high twice in the same hour' => [
            ...$row,
            'firstCalls' => self::HIGH_CALLS,
            'secondCalls' => self::HIGH_CALLS + 10,
            'expectedSeverity' => ApiAlertSeverity::High,
            'expectedFirstRunEscalations' => 1,
        ];
    }

    #[DataProvider('skippedFindingDataProvider')]
    public function testFindingIsSkipped(bool $isRevoked, ?ApiAlertResolution $resolution, string $resolvedAtOffset, int $expectedAlerts): void
    {
        $connection = $this->createConnection();
        if ($isRevoked) {
            $this->getPersonalAccessTokenFacade()->revoke(personalAccessToken: $this->getStoredToken($connection->id), cause: McpConnectionRevocationCause::createByUser());
        }
        if ($resolution instanceof ApiAlertResolution) {
            $resolvedAt = AnzuApp::date()->modify($resolvedAtOffset);
            $this->createAlert(
                connection: $connection,
                status: ApiAlertStatus::Resolved,
                resolution: $resolution,
                lastSeenAt: $resolvedAt,
                resolvedAt: $resolvedAt,
            );
        }

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $alerts = $this->findAlerts($connection);
        self::assertCount($expectedAlerts, $alerts);
        self::assertSame($expectedAlerts - ($resolution instanceof ApiAlertResolution ? 1 : 0), $this->countOpen($alerts));
    }

    /**
     * @return iterable<string, array{isRevoked: bool, resolution: ApiAlertResolution|null, resolvedAtOffset: string, expectedAlerts: int}>
     */
    public static function skippedFindingDataProvider(): iterable
    {
        yield 'revoked connection' => ['isRevoked' => true, 'resolution' => null, 'resolvedAtOffset' => '-1 day', 'expectedAlerts' => 0];
        yield 'ok 29 days ago' => ['isRevoked' => false, 'resolution' => ApiAlertResolution::Ok, 'resolvedAtOffset' => '-29 days', 'expectedAlerts' => 1];
        yield 'ok 31 days ago' => ['isRevoked' => false, 'resolution' => ApiAlertResolution::Ok, 'resolvedAtOffset' => '-31 days', 'expectedAlerts' => 2];
        yield 'disconnected 1 day ago' => [
            'isRevoked' => false,
            'resolution' => ApiAlertResolution::Disconnected,
            'resolvedAtOffset' => '-1 day',
            'expectedAlerts' => 2,
        ];
    }

    public function testRelatedRules(): void
    {
        $hour = $this->createWindowHour();
        $bothRules = $this->createConnection();
        $separateHours = $this->createConnection();
        $this->insertKnownCountry($bothRules, $hour);
        $this->insertKnownCountry($separateHours, $hour);

        $this->dispatchProcessedHours(
            $hour,
            $hour->modify('+2 hours'),
            $this->createGroup(connection: $bothRules, hour: $hour, countries: $this->createValueCounts([self::NEW_COUNTRY])),
            $this->createGroup(connection: $separateHours, hour: $hour, countries: $this->createValueCounts([self::KNOWN_COUNTRY])),
            $this->createGroup(connection: $separateHours, hour: $hour->modify('+1 hour'), toolCalls: 1, countries: $this->createValueCounts([self::NEW_COUNTRY])),
        );

        self::assertSame(
            [TestCallVolumeRule::CODE => [TestNewCountryRule::CODE], TestNewCountryRule::CODE => [TestCallVolumeRule::CODE]],
            $this->collectRelatedRules($bothRules),
        );
        self::assertSame(
            [TestCallVolumeRule::CODE => [], TestNewCountryRule::CODE => []],
            $this->collectRelatedRules($separateHours),
        );
    }

    #[DataProvider('newCountryDataProvider')]
    public function testNewCountryNeedsHistory(string $firstHourOffset, ?string $country, ?ApiAlertSeverity $expectedSeverity): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->insertKnownCountry(connection: $connection, windowFrom: $hour, firstHourOffset: $firstHourOffset);

        $this->detect($this->createGroup(connection: $connection, hour: $hour, toolCalls: 1, countries: [new ApiLogValueCount(value: $country, count: 1)]));

        $alerts = $this->findAlerts($connection);
        self::assertSame(
            null === $expectedSeverity ? [] : [[TestNewCountryRule::CODE, $expectedSeverity]],
            array_map(static fn (AbstractApiAlert $alert): array => [$alert->getRule(), $alert->getSeverity()], $alerts),
        );
    }

    /**
     * @return iterable<string, array{firstHourOffset: string, country: string|null, expectedSeverity: ApiAlertSeverity|null}>
     */
    public static function newCountryDataProvider(): iterable
    {
        yield 'known country' => ['firstHourOffset' => '-8 days', 'country' => self::KNOWN_COUNTRY, 'expectedSeverity' => null];
        yield 'new country' => ['firstHourOffset' => '-8 days', 'country' => self::NEW_COUNTRY, 'expectedSeverity' => ApiAlertSeverity::Low];
        yield 'new country while learning' => ['firstHourOffset' => '-2 days', 'country' => self::NEW_COUNTRY, 'expectedSeverity' => null];
        yield 'new unknown country' => ['firstHourOffset' => '-8 days', 'country' => null, 'expectedSeverity' => ApiAlertSeverity::Low];
    }

    public function testSettingChangesTheThreshold(): void
    {
        $connection = $this->createConnection();
        $this->createRuleSetting(params: [TestCallVolumeParam::MinCalls->value => 20]);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        self::assertSame([], $this->findAlerts($connection));
    }

    #[DataProvider('autoDisconnectDataProvider')]
    public function testAutoDisconnect(McpAuthMethod $authMethod): void
    {
        $connection = $this->createConnection($authMethod);
        $this->createRuleSetting(autoDisconnect: true);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour(), toolCalls: self::HIGH_CALLS));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertStatus::Resolved, $alert->getStatus());
        self::assertSame(ApiAlertResolution::AutoDisconnected, $alert->getResolution());
        self::assertNull($alert->getResolvedBy());
        self::assertNotNull($alert->getOwnerNotifiedAt());
        $this->assertConnectionRevokedByConsole($connection);
        $this->assertApiLogRecordSent([
            ApiLog::FIELD_EVENT => ApiLogEvent::Connection->value,
            ApiLog::FIELD_OPERATION => ApiLogConnectionOperation::AutoRevoked->value,
            ApiLog::FIELD_CREDENTIAL => $this->createCredentialRecord($connection),
            ApiLog::FIELD_PARAMS => ['rule' => TestCallVolumeRule::CODE, 'alertId' => $alert->getId()],
        ]);
        $revokedEvents = $this->getRecordedEvents(McpConnectionRevokedEvent::class);
        self::assertCount(1, $revokedEvents);
        self::assertSame(ApiLogConnectionOperation::AutoRevoked, $revokedEvents[0]->revocation->operation);
        self::assertCount(1, $this->getRecordedEvents(ApiAlertAutoDisconnectedEvent::class));
        self::assertSame(
            [true],
            array_map(static fn (ApiAlertOwnerNotifiedEvent $event): bool => $event->connectionRevoked, $this->getRecordedEvents(ApiAlertOwnerNotifiedEvent::class)),
        );
        self::assertSame([], $this->getRecordedEvents(ApiAlertEscalatedEvent::class));
        $this->assertWarningLoggedOnce(
            ApiAlertEventDispatcher::LOG_MESSAGE_AUTO_DISCONNECTED,
            $this->createAlertLogContext(alertId: $alert->getId(), connection: $connection, severity: ApiAlertSeverity::High),
        );
        $this->assertLoggedMessageCount(0, Level::Warning, ApiAlertEventDispatcher::LOG_MESSAGE_ESCALATED);
    }

    /**
     * @return iterable<string, array{authMethod: McpAuthMethod}>
     */
    public static function autoDisconnectDataProvider(): iterable
    {
        yield 'personal access token' => ['authMethod' => McpAuthMethod::PersonalAccessToken];
        yield 'grant' => ['authMethod' => McpAuthMethod::OAuth];
    }

    public function testAutoDisconnectSkipsAProtectedOwner(): void
    {
        $connection = $this->createConnection(userId: UserFixtures::SUPER_ADMIN_ID);
        $this->createRuleSetting(autoDisconnect: true);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        self::assertSame(ApiAlertStatus::Open, $this->findAlert($connection)->getStatus());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        self::assertSame([], $this->getRecordedEvents(ApiAlertAutoDisconnectedEvent::class));
    }

    public function testFailedAutoDisconnectEscalates(): void
    {
        $connection = $this->createConnection();
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(TestCallVolumeRule::class)->removeConnectionOnEvaluate($connection);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertStatus::Open, $alert->getStatus());
        self::assertSame(ApiAlertSeverity::Medium, $alert->getSeverity());
        $this->assertLoggedMessageCount(1, Level::Warning, ApiAlertDetectionFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        self::assertCount(1, $this->getRecordedEvents(ApiAlertEscalatedEvent::class));
        $this->assertWarningLoggedOnce(
            ApiAlertEventDispatcher::LOG_MESSAGE_ESCALATED,
            $this->createAlertLogContext(alertId: $alert->getId(), connection: $connection, severity: ApiAlertSeverity::Medium),
        );
        $this->assertLoggedMessageCount(0, Level::Warning, ApiAlertEventDispatcher::LOG_MESSAGE_AUTO_DISCONNECTED);
        self::assertSame([], $this->getConnectionRecords(ApiLogConnectionOperation::AutoRevoked));
    }

    public function testOwnerNotify(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);

        $this->detect($this->createGroup(connection: $connection, hour: $hour, lastAt: $hour->modify('+10 minutes')));
        $this->detect($this->createGroup(connection: $connection, hour: $hour, lastAt: $hour->modify('+40 minutes')));

        self::assertNotNull($this->findAlert($connection)->getOwnerNotifiedAt());
        self::assertSame(
            [false],
            array_map(static fn (ApiAlertOwnerNotifiedEvent $event): bool => $event->connectionRevoked, $this->getRecordedEvents(ApiAlertOwnerNotifiedEvent::class)),
        );
    }

    public function testFindingErrorDoesNotStopTheOthers(): void
    {
        $connection = $this->createConnection();
        $foreignConnection = $this->createConnection();
        self::getContainer()->get(TestCallVolumeRule::class)->addForeignFinding($foreignConnection);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $this->assertLoggedOnce(
            level: Level::Error,
            message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_WITHOUT_CONNECTION,
            expectedContext: [
                'rule' => TestCallVolumeRule::CODE,
                'credentialType' => $foreignConnection->authMethod->value,
                'credentialId' => $foreignConnection->id,
            ],
        );
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($connection)->getStatus());
        self::assertSame([], $this->findAlerts($foreignConnection));
    }

    public function testListenerErrorDoesNotStopTheEngine(): void
    {
        $connection = $this->createConnection();
        self::getContainer()->get(self::EVENT_DISPATCHER_SERVICE_ID)->addListener(
            ApiAlertEscalatedEvent::class,
            static function (): void {
                throw new RuntimeException('The escalation listener failed.');
            },
        );

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour(), toolCalls: self::HIGH_CALLS));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertSeverity::High, $alert->getSeverity());
        $this->assertLoggedMessageCount(1, Level::Error, ApiAlertEventDispatcher::LOG_MESSAGE_LISTENER_FAILED);
        $this->assertWarningLoggedOnce(
            ApiAlertEventDispatcher::LOG_MESSAGE_ESCALATED,
            $this->createAlertLogContext(alertId: $alert->getId(), connection: $connection, severity: ApiAlertSeverity::High),
        );
    }

    public function testConnectionsAreProcessedInBatches(): void
    {
        $hour = $this->createWindowHour();
        $groups = $this->createBatchGroups(ApiAlertDetectionFacade::BATCH_SIZE + 1, $hour);

        $this->detect(...$groups);

        self::assertSame(ApiAlertDetectionFacade::BATCH_SIZE + 1, $this->countAlerts());
        $lastCredential = $groups[ApiAlertDetectionFacade::BATCH_SIZE]->credential;
        self::assertInstanceOf(ApiLogCredential::class, $lastCredential);
        $lastConnection = new McpConnection(
            authMethod: $lastCredential->type,
            id: $lastCredential->id,
            clientId: $lastCredential->clientId,
            clientName: $lastCredential->name,
        );
        self::assertSame(AnzuApp::getUserIdConsole(), $this->findAlert($lastConnection)->getCreatedBy()->getId());
        $this->assertLoggedMessageCount(0, Level::Warning, ApiAlertDetectionFacade::LOG_MESSAGE_LOCK_LOST);
    }

    public function testLostLockStopsTheChannel(): void
    {
        $this->foreignLock = new LockFactory(new RedisStore(self::getContainer()->get(self::APP_REDIS_SERVICE_ID)))
            ->createLock(ResourceLocker::REDIS_LOCK_PREFIX . ApiUsageProcessFacade::LOCK_NAME, ApiUsageProcessFacade::LOCK_TTL_SECONDS);
        self::assertTrue($this->foreignLock->acquire());

        $this->detect(...$this->createBatchGroups(ApiAlertDetectionFacade::BATCH_SIZE + 1, $this->createWindowHour()));

        self::assertSame(ApiAlertDetectionFacade::BATCH_SIZE, $this->countAlerts());
        $this->assertWarningLoggedOnce(ApiAlertDetectionFacade::LOG_MESSAGE_LOCK_LOST, ['channel' => 'mcp']);
    }

    public function testMutedPersonalAccessTokenDoesNotMuteTheGrantWithTheSameId(): void
    {
        [$personalAccessToken, $grant] = $this->createConnectionsWithTheSameId();
        $this->createAlert(
            connection: $personalAccessToken,
            status: ApiAlertStatus::Resolved,
            resolution: ApiAlertResolution::Ok,
            resolvedAt: AnzuApp::date(),
        );

        $this->detectBothConnections($personalAccessToken, $grant);

        self::assertSame(0, $this->countOpen($this->findAlerts($personalAccessToken)));
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($grant)->getStatus());
    }

    public function testOpenAlertOfAPersonalAccessTokenIsNotUsedForTheGrantWithTheSameId(): void
    {
        [$personalAccessToken, $grant] = $this->createConnectionsWithTheSameId();
        $this->createAlert(connection: $personalAccessToken);

        $this->detectBothConnections($personalAccessToken, $grant);

        self::assertSame(1, $this->findAlert($personalAccessToken)->getOccurrences());
        self::assertSame(1, $this->findAlert($grant)->getOccurrences());
    }

    public function testRevocationOfAPersonalAccessTokenClosesOnlyItsAlerts(): void
    {
        [$personalAccessToken, $grant] = $this->createConnectionsWithTheSameId();
        $this->detectBothConnections($personalAccessToken, $grant);

        $this->getPersonalAccessTokenFacade()->revoke(personalAccessToken: $this->getStoredToken($personalAccessToken->id), cause: McpConnectionRevocationCause::createByUser());

        self::assertSame(ApiAlertResolution::Disconnected, $this->findAlert($personalAccessToken)->getResolution());
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($grant)->getStatus());
    }

    public function testDisconnectedConnectionIsSkippedInTheSameRun(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->insertKnownCountry($connection, $hour);
        $this->createRuleSetting(autoDisconnect: true);

        $this->detect($this->createGroup(connection: $connection, hour: $hour, countries: $this->createValueCounts([self::NEW_COUNTRY])));

        $alert = $this->findAlert($connection);
        self::assertSame(TestCallVolumeRule::CODE, $alert->getRule());
        self::assertSame(ApiAlertResolution::AutoDisconnected, $alert->getResolution());
    }

    private function detect(ApiLogHourlyGroup ...$groups): void
    {
        $from = min(array_map(static fn (ApiLogHourlyGroup $group): DateTimeImmutable => $group->hour, $groups));
        $until = max(array_map(static fn (ApiLogHourlyGroup $group): DateTimeImmutable => $group->hour, $groups))->modify('+1 hour');
        $this->getEntityManager()->clear();

        $this->dispatchProcessedHours($from, $until, ...$groups);
    }

    private function detectBothConnections(McpConnection $personalAccessToken, McpConnection $grant): void
    {
        $hour = $this->createWindowHour();

        $this->detect(
            $this->createGroup(connection: $personalAccessToken, hour: $hour),
            $this->createGroup(connection: $grant, hour: $hour),
        );
    }

    private function createConnection(
        McpAuthMethod $authMethod = McpAuthMethod::PersonalAccessToken,
        int $userId = UserFixtures::TOKEN_MANAGER_ID,
    ): McpConnection {
        if ($authMethod->is(McpAuthMethod::OAuth)) {
            return $this->createGrant($userId)->getMcpConnection();
        }

        return $this->createToken($userId)->personalAccessToken->getMcpConnection();
    }

    /**
     * @return array{McpConnection, McpConnection}
     */
    private function createConnectionsWithTheSameId(): array
    {
        $personalAccessToken = $this->createConnection();
        $grant = $this->createConnection(McpAuthMethod::OAuth);
        $dbalConnection = $this->getDbalConnection();
        $sharedId = 1 + max(
            (int) $dbalConnection->fetchOne(sprintf('SELECT MAX(id) FROM %s', McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE)),
            (int) $dbalConnection->fetchOne(sprintf('SELECT MAX(id) FROM %s', McpOAuthTestConfiguration::GRANT_TABLE)),
        );
        $dbalConnection->update(
            table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
            data: ['id' => $sharedId],
            criteria: ['id' => $personalAccessToken->id],
        );
        $dbalConnection->update(table: McpOAuthTestConfiguration::GRANT_TABLE, data: ['id' => $sharedId], criteria: ['id' => $grant->id]);
        $this->getEntityManager()->clear();

        return [
            new McpConnection(authMethod: $personalAccessToken->authMethod, id: $sharedId, clientId: $personalAccessToken->clientId, clientName: $personalAccessToken->clientName),
            new McpConnection(authMethod: $grant->authMethod, id: $sharedId, clientId: $grant->clientId, clientName: $grant->clientName),
        ];
    }

    private function insertKnownCountry(McpConnection $connection, DateTimeImmutable $windowFrom, string $firstHourOffset = '-8 days'): void
    {
        $this->insertHourly($this->createGroup(
            connection: $connection,
            hour: $windowFrom->modify($firstHourOffset),
            toolCalls: 1,
            countries: $this->createValueCounts([self::KNOWN_COUNTRY]),
        ));
    }

    /**
     * @return array<string, list<string>>
     */
    private function collectRelatedRules(McpConnection $connection): array
    {
        $relatedRules = [];
        foreach ($this->findAlerts($connection) as $alert) {
            $relatedRules[$alert->getRule()] = $alert->getEvidence()['relatedRules'];
        }
        ksort($relatedRules);

        return $relatedRules;
    }

    private function assertConnectionRevokedByConsole(McpConnection $connection): void
    {
        $this->getEntityManager()->clear();
        $revokable = $connection->authMethod->is(McpAuthMethod::OAuth)
            ? self::getContainer()->get(McpOAuthGrantRepository::class)->find($connection->id)
            : $this->getStoredToken($connection->id);
        if ($revokable instanceof AbstractMcpOAuthGrant) {
            self::assertNotNull($revokable->getRevokedAt());
            self::assertSame(AnzuApp::getUserIdConsole(), $revokable->getModifiedBy()->getId());

            return;
        }
        self::assertNotNull($revokable?->getRevokedAt());
        self::assertSame(AnzuApp::getUserIdConsole(), $revokable?->getModifiedBy()->getId());
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function getConnectionRecords(ApiLogConnectionOperation $operation): array
    {
        return array_values(array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => $operation->value === $record[ApiLog::FIELD_OPERATION],
        ));
    }

    /**
     * @param list<string|null> $values
     *
     * @return list<ApiLogValueCount>
     */
    private function createValueCounts(array $values): array
    {
        return array_map(static fn (?string $value): ApiLogValueCount => new ApiLogValueCount(value: $value, count: 1), $values);
    }

    /**
     * @param list<AbstractApiAlert> $alerts
     */
    private function countOpen(array $alerts): int
    {
        return array_filter($alerts, static fn (AbstractApiAlert $alert): bool => $alert->isOpen()) |> count(...);
    }

    private function countAlerts(): int
    {
        return self::getContainer()->get(ApiAlertRepository::class)->count([]);
    }

    private function getPersonalAccessTokenFacade(): PersonalAccessTokenFacade
    {
        return self::getContainer()->get(PersonalAccessTokenFacade::class);
    }

    private function getDbalConnection(): Connection
    {
        return self::getContainer()->get('doctrine.dbal.default_connection');
    }
}
