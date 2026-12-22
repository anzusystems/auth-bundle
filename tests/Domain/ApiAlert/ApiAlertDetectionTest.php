<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertDetectionFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertListedValues;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOwnerConfirmDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\ApiAlertNotificationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeParam;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Event\PersonalAccessTokenLoadListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use Closure;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Event\PostLoadEventArgs;
use Doctrine\ORM\Events;
use Doctrine\Persistence\ManagerRegistry;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;

final class ApiAlertDetectionTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;

    private const string DETECTED_NAME = 'Detected name';
    private const string NEW_COUNTRY = 'CZ';
    private const string COUNTRY_FORMAT = 'C%d';
    private const string CUT_COUNTRY = 'ZZ';
    private const string SEEN_IP = '192.0.2.1';
    private const string OTHER_IP = '198.51.100.1';
    private const string LATER_IP_FORMAT = '198.51.100.%d';
    private const string THIRD_IP = '203.0.113.1';
    private const int HIGH_CALLS = 60;

    protected function tearDown(): void
    {
        $this->releaseUsageLock();

        parent::tearDown();
    }

    public function testFindingCreatesAnOpenAlert(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $lastAt = $hour->modify('+25 minutes');
        $countries = array_map(static fn (int $index): string => sprintf(self::COUNTRY_FORMAT, $index), range(1, 12));
        $ips = array_map(static fn (int $index): string => sprintf(self::IP_FORMAT, $index), range(1, 12));
        $asns = range(64_501, 64_512);
        $contextIds = array_map(static fn (int $index): string => sprintf('context-%d', $index), range(1, 7));

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour,
            lastAt: $lastAt,
            credentialName: self::DETECTED_NAME,
            countries: $this->createRisingValueCounts($countries),
            asns: $this->createRisingValueCounts(array_map(strval(...), $asns)),
            ips: $this->createRisingValueCounts($ips),
            userAgents: $this->createRisingValueCounts(array_map(static fn (int $index): string => sprintf('Agent%d/1.0', $index), range(1, 7))),
            contextIds: $contextIds,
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
        self::assertSame($hour->format(self::SERIALIZER_DATE_FORMAT), $evidence['hour']);
        self::assertSame(self::HISTORY_DAYS, $evidence['historyDays']);
        self::assertSame(ApiAlertConnectionType::Local->value, $evidence['connectionType']);
        self::assertEquals(
            [[self::EVIDENCE_METRIC => TestApiAlertMetric::CallsPerHour->value, self::EVIDENCE_OBSERVED => self::FINDING_CALLS, 'baseline' => null, 'threshold' => TestCallVolumeParam::MIN_CALLS, self::EVIDENCE_OBSERVED_CUT => false]],
            $evidence[self::EVIDENCE_COMPARISONS],
        );
        self::assertSame(
            [TestCallVolumeParam::MinCalls->value => TestCallVolumeParam::MIN_CALLS, TestCallVolumeParam::HighFromCalls->value => TestCallVolumeParam::HIGH_FROM_CALLS],
            $evidence['params'],
        );
        self::assertSame(array_slice(array: array_reverse($ips), offset: 0, length: ApiAlertEvidence::IPS_LIMIT), $evidence['ips']);
        self::assertSame(array_slice(array: array_reverse($countries), offset: 0, length: ApiAlertEvidence::COUNTRIES_LIMIT), $evidence['countries']);
        self::assertSame(array_slice(array: array_reverse($asns), offset: 0, length: ApiAlertEvidence::ASNS_LIMIT), $evidence['asns']);
        self::assertSame(['agent7', 'agent6', 'agent5', 'agent4', 'agent3'], $evidence['userAgentFamilies']);
        self::assertSame(array_slice(array: $contextIds, offset: 0, length: ApiAlertEvidence::CONTEXT_IDS_LIMIT), $evidence['contextIds']);
        self::assertSame([], $evidence['relatedRules']);
        $notifier = $this->getAlertNotifier();
        self::assertSame([], $notifier->escalatedAlertIds);
        self::assertSame([], $notifier->ownerWarningAlertIds);
        self::assertSame([], $notifier->connectionRevokedAlertIds);
        self::assertSame([], $notifier->autoDisconnectedAlertIds);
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
        self::assertCount($expectedFirstRunEscalations, $this->getAlertNotifier()->escalatedAlertIds);
        $secondHour = $hour->modify($secondHourOffset);
        $secondLastAt = $secondHour->modify('+40 minutes');

        $this->detect($this->createGroup(connection: $connection, hour: $secondHour, toolCalls: $secondCalls, lastAt: $secondLastAt));

        $alert = $this->findAlert($connection);
        self::assertSame($expectedSeverity, $alert->getSeverity());
        self::assertSame($expectedOccurrences, $alert->getOccurrences());
        self::assertCount($expectedFirstRunEscalations + $expectedSecondRunEscalations, $this->getAlertNotifier()->escalatedAlertIds);
        $this->assertLoggedMessageCount(
            expectedCount: $expectedFirstRunEscalations + $expectedSecondRunEscalations,
            level: Level::Warning,
            message: ApiAlertNotificationFacade::LOG_MESSAGE_ESCALATED,
        );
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
        yield 'high, then medium' => [
            ...$row,
            'firstCalls' => self::HIGH_CALLS,
            'secondHourOffset' => '+1 hour',
            'expectedSeverity' => ApiAlertSeverity::High,
            'expectedOccurrences' => 2,
            'expectedWrite' => true,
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
        yield 'ok a day before the end of the mute window' => [
            'isRevoked' => false,
            'resolution' => ApiAlertResolution::Ok,
            'resolvedAtOffset' => sprintf('-%d days', AbstractApiAlert::MUTE_DAYS - 1),
            'expectedAlerts' => 1,
        ];
        yield 'ok a day after the mute window' => [
            'isRevoked' => false,
            'resolution' => ApiAlertResolution::Ok,
            'resolvedAtOffset' => sprintf('-%d days', AbstractApiAlert::MUTE_DAYS + 1),
            'expectedAlerts' => 2,
        ];
        yield 'disconnected 1 day ago' => [
            'isRevoked' => false,
            'resolution' => ApiAlertResolution::Disconnected,
            'resolvedAtOffset' => '-1 day',
            'expectedAlerts' => 2,
        ];
    }

    #[DataProvider('expiredConnectionDataProvider')]
    public function testExpiredConnectionIsSkipped(string $expiredColumn, int $expectedAlerts): void
    {
        $connection = $this->createConnection(McpAuthMethod::OAuth);
        $this->getDbalConnection()->update(
            table: McpOAuthTestConfiguration::GRANT_TABLE,
            data: [$expiredColumn => AnzuApp::date()->modify(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
            criteria: ['id' => $connection->id],
            types: [$expiredColumn => Types::DATETIME_IMMUTABLE],
        );

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        self::assertCount($expectedAlerts, $this->findAlerts($connection));
    }

    /**
     * @return iterable<string, array{expiredColumn: string, expectedAlerts: int}>
     */
    public static function expiredConnectionDataProvider(): iterable
    {
        yield 'grant with an expired refresh token' => [
            'expiredColumn' => McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT,
            'expectedAlerts' => 0,
        ];
        yield 'grant with an expired access token only' => [
            'expiredColumn' => McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT,
            'expectedAlerts' => 1,
        ];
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
        $this->createRuleSetting(ownerNotify: true, autoDisconnect: true);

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
            ApiLog::FIELD_PARAMS => [
                McpConnectionRevocationCause::PARAM_RULE => TestCallVolumeRule::CODE,
                McpConnectionRevocationCause::PARAM_ALERT_ID => $alert->getId(),
            ],
        ]);
        self::assertCount(1, $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::AutoRevoked));
        $notifier = $this->getAlertNotifier();
        self::assertSame([$alert->getId()], $notifier->autoDisconnectedAlertIds);
        self::assertSame([$alert->getId()], $notifier->connectionRevokedAlertIds);
        self::assertSame([], $notifier->ownerWarningAlertIds);
        self::assertSame([], $notifier->escalatedAlertIds);
        $this->assertWarningLoggedOnce(
            ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECTED,
            $this->createAlertLogContext(alertId: $alert->getId(), connection: $connection, severity: ApiAlertSeverity::High),
        );
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Warning, message: ApiAlertNotificationFacade::LOG_MESSAGE_ESCALATED);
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
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
        $this->assertNoAutoDisconnect();
    }

    public function testFailedRevocationIsReportedAndTheRunContinues(): void
    {
        $connection = $this->createConnection();
        $nextConnection = $this->createConnection();
        $this->createRuleSetting(ownerNotify: true, autoDisconnect: true);
        self::getContainer()->get(PersonalAccessTokenLoadListener::class)->failOnLoad();

        $this->detectBothConnections($connection, $nextConnection);

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertStatus::Open, $alert->getStatus());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Warning, message: ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->autoDisconnectFailedAlertIds);
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->ownerWarningAlertIds);
        $nextAlert = $this->findAlert($nextConnection);
        self::assertSame(ApiAlertResolution::AutoDisconnected, $nextAlert->getResolution());
        self::assertSame([$nextAlert->getId()], $this->getAlertNotifier()->autoDisconnectedAlertIds);
    }

    public function testFailedWriteOfTheAutoDisconnectStopsTheChannel(): void
    {
        $connection = $this->createConnection();
        $nextConnection = $this->createConnection();
        $this->createAlert(connection: $connection, lastSeenAt: $this->createWindowHour());
        $this->createRuleSetting(ownerNotify: true, autoDisconnect: true);
        self::getContainer()->get(FailingFlushListener::class)->arm();

        $this->detectBothConnections($connection, $nextConnection);

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Warning, message: ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Error, message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED);
        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertStatus::Open, $alert->getStatus());
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->autoDisconnectFailedAlertIds);
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        self::assertSame([], $this->findAlerts($nextConnection));
    }

    public function testAlertChangedJustBeforeTheAutoDisconnectKeepsTheConnection(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $alert = $this->createAlert(connection: $connection, lastSeenAt: $hour);
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(TestCallVolumeRule::class)->runOnEvaluate(fn () => $this->changeAlertAfterItsNextLoad($alert, [
            McpOAuthTestConfiguration::ALERT_COLUMN_STATUS => ApiAlertStatus::Resolved->value,
            McpOAuthTestConfiguration::ALERT_COLUMN_RESOLUTION => ApiAlertResolution::Ok->value,
        ]));

        $this->detect($this->createGroup(connection: $connection, hour: $hour));

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        self::assertSame(ApiAlertState::Ok, $this->findAlert($connection)->getState());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        $this->assertLoggedMessageCount(
            expectedCount: 1,
            level: Level::Error,
            message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED,
        );
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
        self::assertSame([], $this->getAlertNotifier()->autoDisconnectedAlertIds);
        self::assertSame([], $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::AutoRevoked));
    }

    public function testConfirmedAlertIsDisconnectedOnlyAfterANewValue(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        self::getContainer()->get(TestCallVolumeRule::class)->observeCountries();
        $confirmedGroup = $this->createGroup(connection: $connection, hour: $hour, countries: $this->createValueCounts([self::NEW_COUNTRY]));
        $this->detect($confirmedGroup);
        $this->confirmAlert($this->findAlert($connection));
        $this->createRuleSetting(autoDisconnect: true);

        $this->detect($confirmedGroup);

        self::assertSame(ApiAlertState::OwnerConfirmed, $this->findAlert($connection)->getState());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        $this->assertNoAutoDisconnect();

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour->modify('+1 hour'),
            countries: $this->createValueCounts([self::NEW_COUNTRY, self::OTHER_COUNTRY]),
        ));

        self::assertSame(ApiAlertState::AutoDisconnected, $this->findAlert($connection)->getState());
        self::assertNotNull($this->getStoredToken($connection->id)->getRevokedAt());
    }

    public function testOwnerNotify(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);

        $this->detect($this->createGroup(connection: $connection, hour: $hour, lastAt: $hour->modify('+10 minutes')));
        $this->detect($this->createGroup(connection: $connection, hour: $hour, lastAt: $hour->modify('+40 minutes')));

        $alert = $this->findAlert($connection);
        self::assertNotNull($alert->getOwnerNotifiedAt());
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->ownerWarningAlertIds);
        self::assertSame([], $this->getAlertNotifier()->connectionRevokedAlertIds);
    }

    /**
     * @param list<string> $confirmedCountries
     * @param list<string|null> $countries
     */
    #[DataProvider('ownerConfirmationDataProvider')]
    public function testOwnerConfirmationHoldsForTheObservedValues(
        bool $areCountriesObserved,
        array $confirmedCountries,
        string $hourOffset,
        array $countries,
        ApiAlertState $expectedState,
        int $expectedNewWarnings,
    ): void {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        if ($areCountriesObserved) {
            self::getContainer()->get(TestCallVolumeRule::class)->observeCountries();
        }
        $this->detect($this->createGroup(connection: $connection, hour: $hour, countries: $this->createValueCounts($confirmedCountries)));
        $this->confirmAlert($this->findAlert($connection));
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour->modify($hourOffset),
            countries: $this->createValueCounts($countries),
        ));

        $alert = $this->findAlert($connection);
        self::assertSame($expectedState, $alert->getState());
        self::assertNotNull($alert->getOwnerNotifiedAt());
        self::assertSame(
            array_fill(start_index: 0, count: $expectedNewWarnings, value: $alert->getId()),
            array_slice(array: $this->getAlertNotifier()->ownerWarningAlertIds, offset: $warnings),
        );
    }

    /**
     * @return iterable<string, array{
     *     areCountriesObserved: bool,
     *     confirmedCountries: list<string>,
     *     hourOffset: string,
     *     countries: list<string|null>,
     *     expectedState: ApiAlertState,
     *     expectedNewWarnings: int,
     * }>
     */
    public static function ownerConfirmationDataProvider(): iterable
    {
        $row = [
            'areCountriesObserved' => true,
            'confirmedCountries' => [self::NEW_COUNTRY],
            'hourOffset' => '+1 hour',
            'countries' => [self::NEW_COUNTRY, self::OTHER_COUNTRY],
            'expectedState' => ApiAlertState::Open,
            'expectedNewWarnings' => 1,
        ];
        $confirmedRow = [...$row, 'expectedState' => ApiAlertState::OwnerConfirmed, 'expectedNewWarnings' => 0];
        $fullList = array_map(static fn (int $index): string => sprintf(self::COUNTRY_FORMAT, $index), range(1, ApiAlertEvidence::COMPARISON_VALUES_LIMIT));
        $cutList = [...$fullList, self::CUT_COUNTRY];

        yield 'new country in a newer hour' => $row;
        yield 'new country in the same hour' => [...$row, 'hourOffset' => '+0 hours'];
        yield 'cut list that may have lost a new country' => [...$row, 'confirmedCountries' => $cutList, 'countries' => $cutList];
        yield 'confirmed country in a newer hour' => [...$confirmedRow, 'countries' => [self::NEW_COUNTRY]];
        yield 'confirmed full list in a newer hour' => [...$confirmedRow, 'confirmedCountries' => $fullList, 'countries' => $fullList];
        yield 'rule of numbers' => [...$confirmedRow, 'areCountriesObserved' => false];
    }

    public function testPendingValueWaitsForTheOwnerAfterAFindingWithoutIt(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour, invalidSecretIps: [self::SEEN_IP]);
        $this->confirmAlert($this->findAlert($connection));
        $cutList = [
            self::SEEN_IP,
            self::OTHER_IP,
            ...array_map(static fn (int $index): string => sprintf(self::LATER_IP_FORMAT, $index), range(11, 9 + ApiAlertEvidence::COMPARISON_VALUES_LIMIT)),
        ];
        $keptPending = array_slice(array: $cutList, offset: 1, length: ApiAlertEvidence::COMPARISON_VALUES_LIMIT - 1);
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+1 hour'), invalidSecretIps: $cutList);

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+2 hours'), invalidSecretIps: [self::SEEN_IP, self::THIRD_IP]);

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::Open, $alert->getState());
        self::assertSame([self::SEEN_IP, self::THIRD_IP], $alert->getEvidence()[self::EVIDENCE_COMPARISONS][1][self::EVIDENCE_OBSERVED]);
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::InvalidSecretIps,
            expectedPending: [self::THIRD_IP, ...$keptPending],
            expectedConfirmed: [self::SEEN_IP],
        );
        self::assertTrue($alert->getEvidence()[self::EVIDENCE_PENDING_VALUES_CUT]);
        $this->confirmAlert($alert);
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+3 hours'), invalidSecretIps: [self::OTHER_IP]);

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::OwnerConfirmed, $alert->getState());
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::InvalidSecretIps,
            expectedPending: [],
            expectedConfirmed: [self::SEEN_IP, self::THIRD_IP, ...$keptPending],
        );
        self::assertFalse($alert->getEvidence()[self::EVIDENCE_PENDING_VALUES_CUT]);
        self::assertCount($warnings, $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testPendingValueOverTheLimitSetsTheCutFlag(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $storedIps = array_map(static fn (int $index): string => sprintf(self::LATER_IP_FORMAT, $index), range(1, ApiAlertEvidence::LISTED_VALUES_LIMIT));
        $this->createAlert(
            connection: $connection,
            lastSeenAt: $hour,
            pendingValues: [new ApiAlertListedValues(metric: TestApiAlertMetric::InvalidSecretIps->value, values: $storedIps)],
        );
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+1 hour'), invalidSecretIps: [self::SEEN_IP]);

        $alert = $this->findAlert($connection);
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::InvalidSecretIps,
            expectedPending: [self::SEEN_IP, ...array_slice(array: $storedIps, offset: 0, length: -1)],
            expectedConfirmed: [],
        );
        self::assertTrue($alert->getEvidence()[self::EVIDENCE_PENDING_VALUES_CUT]);
    }

    public function testFindingErrorDoesNotStopTheOthers(): void
    {
        $connection = $this->createConnection();
        self::getContainer()->get(TestCallVolumeRule::class)->addFindingWithoutHour();

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED);
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($connection)->getStatus());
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
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Warning, message: ApiAlertDetectionFacade::LOG_MESSAGE_LOCK_LOST);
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

    public function testRevocationOfAPersonalAccessTokenClosesOnlyItsAlerts(): void
    {
        [$personalAccessToken, $grant] = $this->createConnectionsWithTheSameId();
        $this->detectBothConnections($personalAccessToken, $grant);

        $this->getPersonalAccessTokenFacade()->revoke(personalAccessToken: $this->getStoredToken($personalAccessToken->id), cause: McpConnectionRevocationCause::createByUser());

        self::assertSame(ApiAlertResolution::Disconnected, $this->findAlert($personalAccessToken)->getResolution());
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($grant)->getStatus());
    }

    private function detect(ApiLogHourlyGroup ...$groups): void
    {
        $hours = array_map(static fn (ApiLogHourlyGroup $group): DateTimeImmutable => $group->hour, $groups);
        $from = min($hours);
        $until = max($hours)->modify('+1 hour');
        $this->getEntityManager()->clear();

        $this->detectProcessedHours($from, $until, ...$groups);
    }

    /**
     * @param list<string> $invalidSecretIps
     */
    private function detectInvalidSecretIps(McpConnection $connection, DateTimeImmutable $hour, array $invalidSecretIps): void
    {
        $ips = $this->createValueCounts($invalidSecretIps);

        $this->detect($this->createGroup(connection: $connection, hour: $hour, ips: $ips, invalidSecretIps: $ips));
    }

    private function detectBothConnections(McpConnection $first, McpConnection $second): void
    {
        $hour = $this->createWindowHour();

        $this->detect(
            $this->createGroup(connection: $first, hour: $hour),
            $this->createGroup(connection: $second, hour: $hour),
        );
    }

    private function createConnection(
        McpAuthMethod $authMethod = McpAuthMethod::PersonalAccessToken,
        int $userId = UserFixtures::TOKEN_MANAGER_ID,
    ): McpConnection {
        if ($authMethod->is(McpAuthMethod::OAuth)) {
            return $this->createGrant($userId)->getMcpConnection();
        }

        return $this->createPersonalAccessTokenConnection($userId);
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

    private function confirmAlert(AbstractApiAlert $alert): void
    {
        self::getContainer()->get(ApiAlertManager::class)->markOwnerNotified($alert);
        $dto = new ApiAlertOwnerConfirmDto();
        $dto->lockingVersion = $alert->getLockingVersion();
        self::getContainer()->get(ApiAlertFacade::class)->confirmByOwner(alert: $alert, dto: $dto, user: $alert->getUser());
    }

    /**
     * The engine checks the state of the alert by a refresh, so the change comes right after that check.
     *
     * @param array<string, string> $columns
     */
    private function changeAlertAfterItsNextLoad(AbstractApiAlert $alert, array $columns): void
    {
        $this->getEntityManager()->getEventManager()->addEventListener(
            Events::postLoad,
            new class(fn () => $this->changeStoredAlert($alert, $columns)) {
                public function __construct(
                    private ?Closure $change,
                ) {
                }

                public function postLoad(PostLoadEventArgs $args): void
                {
                    if (null === $this->change || false === $args->getObject() instanceof AbstractApiAlert) {
                        return;
                    }
                    $change = $this->change;
                    $this->change = null;
                    $change();
                }
            },
        );
    }

    /**
     * @param list<string|null> $expectedPending
     * @param list<string|null> $expectedConfirmed
     */
    private function assertOwnerValues(AbstractApiAlert $alert, TestApiAlertMetric $metric, array $expectedPending, array $expectedConfirmed): void
    {
        $evidence = $alert->getEvidence();

        self::assertSame($this->createListedValuesData($metric, $expectedPending), $evidence[self::EVIDENCE_PENDING_VALUES]);
        self::assertSame($this->createListedValuesData($metric, $expectedConfirmed), $evidence[self::EVIDENCE_CONFIRMED_VALUES]);
    }

    /**
     * @param list<string|null> $values
     *
     * @return list<array{metric: string, values: list<string|null>}>
     */
    private function createListedValuesData(TestApiAlertMetric $metric, array $values): array
    {
        return empty($values) ? [] : [[self::EVIDENCE_METRIC => $metric->value, self::EVIDENCE_VALUES => $values]];
    }

    private function assertConnectionRevokedByConsole(McpConnection $connection): void
    {
        $this->getEntityManager()->clear();
        $revokable = $connection->authMethod->is(McpAuthMethod::OAuth)
            ? self::getContainer()->get(McpOAuthGrantRepository::class)->find($connection->id)
            : $this->getStoredToken($connection->id);
        self::assertNotNull($revokable?->getRevokedAt());
        self::assertSame(AnzuApp::getUserIdConsole(), $revokable?->getModifiedBy()->getId());
    }

    private function assertNoAutoDisconnect(): void
    {
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Warning, message: ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        self::assertSame([], $this->getAlertNotifier()->autoDisconnectedAlertIds);
        self::assertSame([], $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::AutoRevoked));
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
     * @param list<string> $values from the least to the most frequent one
     *
     * @return list<ApiLogValueCount>
     */
    private function createRisingValueCounts(array $values): array
    {
        return array_map(
            static fn (string $value, int $count): ApiLogValueCount => new ApiLogValueCount(value: $value, count: $count),
            $values,
            range(1, count($values)),
        );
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
}
