<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertDetectionFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOwnerConfirmDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\ApiAlertNotificationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeParam;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Event\PersonalAccessTokenLoadListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Domain\ApiUsage\ApiUsageProcessLock;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Util\ResourceLocker;
use AnzuSystems\Contracts\AnzuApp;
use Closure;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Event\PostLoadEventArgs;
use Doctrine\ORM\Event\PostPersistEventArgs;
use Doctrine\ORM\Event\PrePersistEventArgs;
use Doctrine\ORM\Events;
use Doctrine\Persistence\ManagerRegistry;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\LockInterface;
use Symfony\Component\Lock\Store\RedisStore;

final class ApiAlertDetectionTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;

    private const string DETECTED_NAME = 'Detected name';
    private const string KNOWN_COUNTRY = self::COUNTRY;
    private const string NEW_COUNTRY = 'CZ';
    private const string SEEN_IP = '192.0.2.1';
    private const string OTHER_IP = '198.51.100.1';
    private const string THIRD_IP = '203.0.113.1';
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
        self::assertSame($hour->format(self::SERIALIZER_DATE_FORMAT), $evidence['hour']);
        self::assertSame(self::HISTORY_DAYS, $evidence['historyDays']);
        self::assertSame(ApiAlertConnectionType::Local->value, $evidence['connectionType']);
        self::assertEquals(
            [['metric' => TestApiAlertMetric::CallsPerHour->value, self::EVIDENCE_OBSERVED => self::FINDING_CALLS, 'baseline' => null, 'threshold' => TestCallVolumeParam::MIN_CALLS]],
            $evidence[self::EVIDENCE_COMPARISONS],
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
    public function testExpiredConnectionIsSkipped(McpAuthMethod $authMethod, string $expiredColumn, int $expectedAlerts): void
    {
        $connection = $this->createConnection($authMethod);
        $this->getDbalConnection()->update(
            table: $authMethod->is(McpAuthMethod::OAuth) ? McpOAuthTestConfiguration::GRANT_TABLE : McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
            data: [$expiredColumn => AnzuApp::date()->modify(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
            criteria: ['id' => $connection->id],
            types: [$expiredColumn => Types::DATETIME_IMMUTABLE],
        );

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        self::assertCount($expectedAlerts, $this->findAlerts($connection));
    }

    /**
     * @return iterable<string, array{authMethod: McpAuthMethod, expiredColumn: string, expectedAlerts: int}>
     */
    public static function expiredConnectionDataProvider(): iterable
    {
        yield 'expired personal access token' => [
            'authMethod' => McpAuthMethod::PersonalAccessToken,
            'expiredColumn' => McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT,
            'expectedAlerts' => 0,
        ];
        yield 'expired grant' => [
            'authMethod' => McpAuthMethod::OAuth,
            'expiredColumn' => McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT,
            'expectedAlerts' => 0,
        ];
        yield 'grant with an expired refresh token' => [
            'authMethod' => McpAuthMethod::OAuth,
            'expiredColumn' => McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT,
            'expectedAlerts' => 0,
        ];
        yield 'grant with an expired access token only' => [
            'authMethod' => McpAuthMethod::OAuth,
            'expiredColumn' => McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT,
            'expectedAlerts' => 1,
        ];
    }

    public function testRelatedRules(): void
    {
        $hour = $this->createWindowHour();
        $bothRules = $this->createConnection();
        $separateHours = $this->createConnection();
        $this->insertKnownCountry($bothRules, $hour);
        $this->insertKnownCountry($separateHours, $hour);

        $this->detectProcessedHours(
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
        self::assertCount(1, $this->getConnectionRecords(ApiLogConnectionOperation::AutoRevoked));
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

    public function testFailedAutoDisconnectEscalates(): void
    {
        $connection = $this->createConnection();
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(TestCallVolumeRule::class)->removeConnectionOnEvaluate($connection);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertStatus::Open, $alert->getStatus());
        self::assertSame(ApiAlertSeverity::Medium, $alert->getSeverity());
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Warning, message: ApiAlertDetectionFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->escalatedAlertIds);
        $this->assertWarningLoggedOnce(
            ApiAlertNotificationFacade::LOG_MESSAGE_ESCALATED,
            $this->createAlertLogContext(alertId: $alert->getId(), connection: $connection, severity: ApiAlertSeverity::Medium),
        );
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Warning, message: ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECTED);
        self::assertSame([], $this->getConnectionRecords(ApiLogConnectionOperation::AutoRevoked));
    }

    public function testFailedRevocationEscalatesAndTheRunContinues(): void
    {
        $connection = $this->createConnection();
        $nextConnection = $this->createConnection();
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(PersonalAccessTokenLoadListener::class)->failOnLoad();

        $this->detectBothConnections($connection, $nextConnection);

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertStatus::Open, $alert->getStatus());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Warning, message: ApiAlertDetectionFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->escalatedAlertIds);
        $nextAlert = $this->findAlert($nextConnection);
        self::assertSame(ApiAlertResolution::AutoDisconnected, $nextAlert->getResolution());
        self::assertSame([$nextAlert->getId()], $this->getAlertNotifier()->autoDisconnectedAlertIds);
    }

    public function testClosedEntityManagerStopsTheChannel(): void
    {
        $connection = $this->createConnection();
        $nextConnection = $this->createConnection();
        $alert = $this->createAlert(connection: $connection, lastSeenAt: $this->createWindowHour()->modify('-1 hour'));
        self::getContainer()->get(FailingFlushListener::class)->arm();

        $this->detectBothConnections($connection, $nextConnection);

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED);
        self::assertSame($alert->getLockingVersion(), $this->findAlert($connection)->getLockingVersion());
        self::assertSame([], $this->findAlerts($nextConnection));
    }

    public function testFailedWriteOfTheAutoDisconnectStopsTheChannel(): void
    {
        $connection = $this->createConnection();
        $nextConnection = $this->createConnection();
        $this->createAlert(connection: $connection, lastSeenAt: $this->createWindowHour());
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(FailingFlushListener::class)->arm();

        $this->detectBothConnections($connection, $nextConnection);

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Warning, message: ApiAlertDetectionFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Error, message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED);
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($connection)->getStatus());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        self::assertSame([], $this->findAlerts($nextConnection));
    }

    public function testConnectionRevokedDuringTheRunGetsNoAlert(): void
    {
        $connection = $this->createConnection();
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(TestCallVolumeRule::class)->revokeConnectionOnEvaluate($connection);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        self::assertSame([], $this->findAlerts($connection));
        $this->assertNoAutoDisconnect();
    }

    #[DataProvider('revokedBeforeStoringDataProvider')]
    public function testConnectionRevokedBeforeItsNewAlertIsStoredClosesTheAlert(bool $autoDisconnect): void
    {
        $connection = $this->createConnection();
        $this->createRuleSetting(ownerNotify: true, autoDisconnect: $autoDisconnect);
        $this->revokeOnAlertPersist();

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour(), toolCalls: self::HIGH_CALLS));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertResolution::Disconnected, $alert->getResolution());
        self::assertNull($alert->getResolvedBy());
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
        self::assertSame([], $this->getAlertNotifier()->ownerWarningAlertIds);
        $this->assertNoAutoDisconnect();
    }

    /**
     * @return iterable<string, array{autoDisconnect: bool}>
     */
    public static function revokedBeforeStoringDataProvider(): iterable
    {
        yield 'rule without the automatic disconnect' => ['autoDisconnect' => false];
        yield 'rule with the automatic disconnect' => ['autoDisconnect' => true];
    }

    public function testNewAlertClosedByTheRevocationItselfIsNotClosedAgain(): void
    {
        $connection = $this->createConnection();
        $this->revokeAndResolveAfterAlertPersist();

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertResolution::Disconnected, $alert->getResolution());
        self::assertSame(UserFixtures::SUPER_ADMIN_ID, $alert->getResolvedBy()?->getId());
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Error, message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED);
    }

    public function testConnectionRevokedDuringItsAutoDisconnectLeavesTheAlertsToThatRevocation(): void
    {
        $connection = $this->createConnection();
        $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE);
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(PersonalAccessTokenLoadListener::class)->revokeOnLoad();

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        self::assertSame(2, $this->countOpen($this->findAlerts($connection)));
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
        $this->assertNoAutoDisconnect();

        self::getContainer()->get(ApiAlertRevocationFacade::class)->process(new McpConnectionRevocation(
            connection: $connection,
            cause: McpConnectionRevocationCause::createByUser($this->getUser(UserFixtures::SUPER_ADMIN_ID)),
        ));

        self::assertSame(
            [[ApiAlertResolution::Disconnected, UserFixtures::SUPER_ADMIN_ID], [ApiAlertResolution::Disconnected, UserFixtures::SUPER_ADMIN_ID]],
            array_map(
                static fn (AbstractApiAlert $alert): array => [$alert->getResolution(), $alert->getResolvedBy()?->getId()],
                $this->findAlerts($connection),
            ),
        );
    }

    public function testAlertResolvedAsOkDuringTheRunIsNotDisconnected(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $alert = $this->createAlert(connection: $connection, lastSeenAt: $hour);
        $this->createRuleSetting(autoDisconnect: true);
        $this->changeAlertOnEvaluate($alert, [
            McpOAuthTestConfiguration::ALERT_COLUMN_STATUS => ApiAlertStatus::Resolved->value,
            McpOAuthTestConfiguration::ALERT_COLUMN_RESOLUTION => ApiAlertResolution::Ok->value,
        ]);

        $this->detect(
            $this->createGroup(connection: $connection, hour: $hour),
            $this->createGroup(connection: $connection, hour: $hour->modify('+1 hour')),
        );

        self::assertSame(ApiAlertResolution::Ok, $this->findAlert($connection)->getResolution());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        $this->assertNoAutoDisconnect();
    }

    /**
     * @param array<string, string> $columns
     */
    #[DataProvider('changedBeforeDisconnectDataProvider')]
    public function testAlertChangedJustBeforeTheAutoDisconnectKeepsTheConnection(
        array $columns,
        ApiAlertState $expectedState,
    ): void {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $alert = $this->createAlert(connection: $connection, lastSeenAt: $hour);
        $this->createRuleSetting(autoDisconnect: true);
        self::getContainer()->get(TestCallVolumeRule::class)->runOnEvaluate(fn () => $this->changeAlertAfterItsNextLoad($alert, $columns));

        $this->detect($this->createGroup(connection: $connection, hour: $hour));

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        self::assertSame($expectedState, $this->findAlert($connection)->getState());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        $this->assertLoggedMessageCount(
            expectedCount: 1,
            level: Level::Error,
            message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED,
        );
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
        self::assertSame([], $this->getAlertNotifier()->autoDisconnectedAlertIds);
        self::assertSame([], $this->getConnectionRecords(ApiLogConnectionOperation::AutoRevoked));
    }

    /**
     * @return iterable<string, array{columns: array<string, string>, expectedState: ApiAlertState}>
     */
    public static function changedBeforeDisconnectDataProvider(): iterable
    {
        yield 'resolved as ok' => [
            'columns' => [
                McpOAuthTestConfiguration::ALERT_COLUMN_STATUS => ApiAlertStatus::Resolved->value,
                McpOAuthTestConfiguration::ALERT_COLUMN_RESOLUTION => ApiAlertResolution::Ok->value,
            ],
            'expectedState' => ApiAlertState::Ok,
        ];
        yield 'confirmed by the owner' => [
            'columns' => [McpOAuthTestConfiguration::ALERT_COLUMN_OWNER_CONFIRMED_AT => McpOAuthTestConfiguration::CHANGED_MEANWHILE_AT],
            'expectedState' => ApiAlertState::OwnerConfirmed,
        ];
    }

    public function testAlertConfirmedDuringTheRunIsClosedByTheAutoDisconnect(): void
    {
        $connection = $this->createConnection();
        $confirmedAlert = $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE);
        $this->createRuleSetting(autoDisconnect: true);
        $this->changeAlertOnEvaluate($confirmedAlert, [McpOAuthTestConfiguration::ALERT_COLUMN_OWNER_CONFIRMED_AT => AnzuApp::date()->format(self::DATETIME_FORMAT)]);

        $this->detect($this->createGroup(connection: $connection, hour: $this->createWindowHour()));

        $alerts = $this->findAlerts($connection);
        self::assertSame(
            [[TestNewCountryRule::CODE, ApiAlertResolution::AutoDisconnected], [TestCallVolumeRule::CODE, ApiAlertResolution::AutoDisconnected]],
            array_map(static fn (AbstractApiAlert $alert): array => [$alert->getRule(), $alert->getResolution()], $alerts),
        );
        self::assertNotNull($alerts[0]->getOwnerConfirmedAt());
        self::assertSame([$alerts[1]->getId()], $this->getAlertNotifier()->autoDisconnectedAlertIds);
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
        bool $ownerNotify,
        array $confirmedCountries,
        string $hourOffset,
        int $calls,
        array $countries,
        ApiAlertState $expectedState,
        bool $expectedOwnerNotified,
        int $expectedNewWarnings,
    ): void {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: $ownerNotify);
        if ($areCountriesObserved) {
            self::getContainer()->get(TestCallVolumeRule::class)->observeCountries();
        }
        $this->detect($this->createGroup(connection: $connection, hour: $hour, countries: $this->createValueCounts($confirmedCountries)));
        $this->confirmAlert($this->findAlert($connection));
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour->modify($hourOffset),
            toolCalls: $calls,
            countries: $this->createValueCounts($countries),
        ));

        $alert = $this->findAlert($connection);
        self::assertSame($expectedState, $alert->getState());
        self::assertSame($expectedOwnerNotified, $alert->getOwnerNotifiedAt() instanceof DateTimeImmutable);
        self::assertSame(
            array_fill(start_index: 0, count: $expectedNewWarnings, value: $alert->getId()),
            array_slice(array: $this->getAlertNotifier()->ownerWarningAlertIds, offset: $warnings),
        );
    }

    /**
     * @return iterable<string, array{
     *     areCountriesObserved: bool,
     *     ownerNotify: bool,
     *     confirmedCountries: list<string>,
     *     hourOffset: string,
     *     calls: int,
     *     countries: list<string|null>,
     *     expectedState: ApiAlertState,
     *     expectedOwnerNotified: bool,
     *     expectedNewWarnings: int,
     * }>
     */
    public static function ownerConfirmationDataProvider(): iterable
    {
        $row = [
            'areCountriesObserved' => true,
            'ownerNotify' => true,
            'confirmedCountries' => [self::NEW_COUNTRY],
            'hourOffset' => '+1 hour',
            'calls' => self::FINDING_CALLS,
            'countries' => [self::NEW_COUNTRY, self::OTHER_COUNTRY],
            'expectedState' => ApiAlertState::Open,
            'expectedOwnerNotified' => true,
            'expectedNewWarnings' => 1,
        ];
        $confirmedRow = [...$row, 'expectedState' => ApiAlertState::OwnerConfirmed, 'expectedNewWarnings' => 0];
        $fullList = array_map(static fn (int $index): string => sprintf('C%d', $index), range(1, ApiAlertEvidence::COMPARISON_VALUES_LIMIT));

        yield 'new country in a newer hour' => $row;
        yield 'new unknown country in a newer hour' => [...$row, 'countries' => [null]];
        yield 'new country in the same hour' => [...$row, 'hourOffset' => '+0 hours'];
        yield 'new country in the same hour with a higher severity' => [...$row, 'hourOffset' => '+0 hours', 'calls' => self::HIGH_CALLS];
        yield 'full list that may have lost a new country' => [...$row, 'confirmedCountries' => $fullList, 'countries' => $fullList];
        yield 'new country and a rule that does not notify the owner' => [
            ...$row,
            'ownerNotify' => false,
            'expectedOwnerNotified' => false,
            'expectedNewWarnings' => 0,
        ];
        yield 'confirmed country in a newer hour' => [...$confirmedRow, 'countries' => [self::NEW_COUNTRY]];
        yield 'confirmed country in the same hour' => [...$confirmedRow, 'hourOffset' => '+0 hours', 'countries' => [self::NEW_COUNTRY]];
        yield 'confirmed full list in the same hour' => [
            ...$confirmedRow,
            'confirmedCountries' => $fullList,
            'hourOffset' => '+0 hours',
            'countries' => $fullList,
        ];
        yield 'confirmed full list in the same hour with a higher severity' => [
            ...$row,
            'confirmedCountries' => $fullList,
            'hourOffset' => '+0 hours',
            'calls' => self::HIGH_CALLS,
            'countries' => $fullList,
        ];
        yield 'confirmed country in the same hour with a higher severity' => [
            ...$confirmedRow,
            'hourOffset' => '+0 hours',
            'calls' => self::HIGH_CALLS,
            'countries' => [self::NEW_COUNTRY],
        ];
        yield 'one of the confirmed countries in a newer hour' => [
            ...$confirmedRow,
            'confirmedCountries' => [self::NEW_COUNTRY, self::OTHER_COUNTRY],
            'countries' => [self::OTHER_COUNTRY],
        ];
        yield 'rule of numbers' => [...$confirmedRow, 'areCountriesObserved' => false];
    }

    /**
     * @param list<string> $ips
     * @param list<string> $invalidSecretIps
     */
    #[DataProvider('ownerConfirmationOfInvalidSecretIpsDataProvider')]
    public function testOwnerConfirmationHoldsForTheIpsOfTheRejectedAttempts(
        array $ips,
        array $invalidSecretIps,
        ApiAlertState $expectedState,
        int $expectedNewWarnings,
    ): void {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();
        $seenIps = $this->createValueCounts([self::SEEN_IP]);
        $this->detect($this->createGroup(connection: $connection, hour: $hour, ips: $seenIps, invalidSecretIps: $seenIps));
        $this->confirmAlert($this->findAlert($connection));
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour,
            ips: $this->createValueCounts($ips),
            invalidSecretIps: $this->createValueCounts($invalidSecretIps),
        ));

        $alert = $this->findAlert($connection);
        self::assertSame($expectedState, $alert->getState());
        self::assertSame(
            array_fill(start_index: 0, count: $expectedNewWarnings, value: $alert->getId()),
            array_slice(array: $this->getAlertNotifier()->ownerWarningAlertIds, offset: $warnings),
        );
    }

    /**
     * @return iterable<string, array{ips: list<string>, invalidSecretIps: list<string>, expectedState: ApiAlertState, expectedNewWarnings: int}>
     */
    public static function ownerConfirmationOfInvalidSecretIpsDataProvider(): iterable
    {
        $bothIps = [self::SEEN_IP, self::OTHER_IP];
        $confirmedRow = ['expectedState' => ApiAlertState::OwnerConfirmed, 'expectedNewWarnings' => 0];

        yield 'new IP of a rejected attempt' => [
            'ips' => $bothIps,
            'invalidSecretIps' => $bothIps,
            'expectedState' => ApiAlertState::Open,
            'expectedNewWarnings' => 1,
        ];
        yield 'seen IP of a rejected attempt' => ['ips' => [self::SEEN_IP], 'invalidSecretIps' => [self::SEEN_IP], ...$confirmedRow];
        yield 'new IP of a call of the owner' => ['ips' => $bothIps, 'invalidSecretIps' => [self::SEEN_IP], ...$confirmedRow];
    }

    public function testValueConfirmedInAnEarlierHourKeepsTheConfirmation(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeCountries();
        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour,
            countries: $this->createValueCounts([self::NEW_COUNTRY, self::OTHER_COUNTRY]),
        ));
        $this->confirmAlert($this->findAlert($connection));
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detect($this->createGroup(connection: $connection, hour: $hour->modify('+1 hour'), countries: $this->createValueCounts([self::OTHER_COUNTRY])));
        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour->modify('+2 hours'),
            toolCalls: self::FINDING_CALLS + 5,
            countries: $this->createValueCounts([self::NEW_COUNTRY]),
        ));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::OwnerConfirmed, $alert->getState());
        self::assertSame(3, $alert->getOccurrences());
        self::assertSame(self::FINDING_CALLS + 5, $alert->getEvidence()[self::EVIDENCE_COMPARISONS][0][self::EVIDENCE_OBSERVED]);
        self::assertSame([self::NEW_COUNTRY], $alert->getEvidence()[self::EVIDENCE_COMPARISONS][1][self::EVIDENCE_OBSERVED]);
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::NewCountries,
            expectedPending: [],
            expectedConfirmed: [self::NEW_COUNTRY, self::OTHER_COUNTRY],
        );
        self::assertCount($warnings, $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testValueConfirmedBeforeALostConfirmationKeepsTheNextOne(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour, invalidSecretIps: [self::SEEN_IP, self::OTHER_IP]);
        $this->confirmAlert($this->findAlert($connection));

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+1 hour'), invalidSecretIps: [self::SEEN_IP, self::THIRD_IP]);
        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::Open, $alert->getState());
        self::assertSame([self::SEEN_IP, self::THIRD_IP], $alert->getEvidence()[self::EVIDENCE_COMPARISONS][1][self::EVIDENCE_OBSERVED]);
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::InvalidSecretIps,
            expectedPending: [self::THIRD_IP],
            expectedConfirmed: [self::SEEN_IP, self::OTHER_IP],
        );
        $this->confirmAlert($alert);
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+2 hours'), invalidSecretIps: [self::OTHER_IP]);

        self::assertSame(ApiAlertState::OwnerConfirmed, $this->findAlert($connection)->getState());
        self::assertCount($warnings, $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testPendingValueWaitsForTheOwnerAfterAFindingWithoutIt(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour, invalidSecretIps: [self::SEEN_IP]);
        $this->confirmAlert($this->findAlert($connection));
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+1 hour'), invalidSecretIps: [self::SEEN_IP, self::OTHER_IP]);

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+2 hours'), invalidSecretIps: [self::SEEN_IP, self::THIRD_IP]);

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::Open, $alert->getState());
        self::assertSame([self::SEEN_IP, self::THIRD_IP], $alert->getEvidence()[self::EVIDENCE_COMPARISONS][1][self::EVIDENCE_OBSERVED]);
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::InvalidSecretIps,
            expectedPending: [self::THIRD_IP, self::OTHER_IP],
            expectedConfirmed: [self::SEEN_IP],
        );
        $this->confirmAlert($alert);
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+3 hours'), invalidSecretIps: [self::OTHER_IP]);

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::OwnerConfirmed, $alert->getState());
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::InvalidSecretIps,
            expectedPending: [],
            expectedConfirmed: [self::SEEN_IP, self::THIRD_IP, self::OTHER_IP],
        );
        self::assertCount($warnings, $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testFullPendingListDoesNotCutTheConfirmedValueOfTheLastFinding(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour, invalidSecretIps: [self::SEEN_IP]);
        $this->confirmAlert($this->findAlert($connection));
        $pendingIps = array_map(static fn (int $index): string => sprintf('198.51.100.%d', $index), range(1, ApiAlertEvidence::LISTED_VALUES_LIMIT));
        foreach (array_chunk($pendingIps, ApiAlertEvidence::COMPARISON_VALUES_LIMIT) as $ips) {
            $hour = $hour->modify('+1 hour');
            $this->detectInvalidSecretIps(connection: $connection, hour: $hour, invalidSecretIps: $ips);
        }
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+1 hour'), invalidSecretIps: [self::SEEN_IP]);
        $alert = $this->findAlert($connection);
        $pendingValues = array_first($alert->getEvidence()[self::EVIDENCE_PENDING_VALUES]);
        self::assertCount(ApiAlertEvidence::LISTED_VALUES_LIMIT, $pendingValues['values'] ?? []);
        $this->confirmAlert($alert);
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+2 hours'), invalidSecretIps: [self::SEEN_IP]);

        self::assertSame(ApiAlertState::OwnerConfirmed, $this->findAlert($connection)->getState());
        self::assertCount($warnings, $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testRecomputedHourKeepsTheConfirmationOfMoreValuesThanAFindingLists(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeInvalidSecretIps();
        $ips = array_map(static fn (int $index): string => sprintf('192.0.2.%d', $index), range(11, 11 + ApiAlertEvidence::COMPARISON_VALUES_LIMIT));
        $lastIps = array_slice(array: $ips, offset: -2);
        $this->detectInvalidSecretIps(
            connection: $connection,
            hour: $hour,
            invalidSecretIps: array_slice(array: $ips, offset: 0, length: ApiAlertEvidence::COMPARISON_VALUES_LIMIT),
        );
        $this->confirmAlert($this->findAlert($connection));
        $nextHour = $hour->modify('+1 hour');
        $this->detectInvalidSecretIps(connection: $connection, hour: $nextHour, invalidSecretIps: $lastIps);
        $this->confirmAlert($this->findAlert($connection));
        $warnings = count($this->getAlertNotifier()->ownerWarningAlertIds);

        $this->detectInvalidSecretIps(connection: $connection, hour: $nextHour, invalidSecretIps: $lastIps);
        $this->detectInvalidSecretIps(connection: $connection, hour: $hour->modify('+2 hours'), invalidSecretIps: $lastIps);

        self::assertSame(ApiAlertState::OwnerConfirmed, $this->findAlert($connection)->getState());
        self::assertCount($warnings, $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testConfirmedCountryKnownFromTheHistoryIsNotListedAsNew(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $nextHour = $hour->modify('+1 hour');
        $this->insertKnownCountry($connection, $hour);
        $newCountryGroup = $this->createGroup(connection: $connection, hour: $hour, toolCalls: 1, countries: $this->createValueCounts([self::NEW_COUNTRY]));
        $this->detect($newCountryGroup);
        $this->confirmAlert($this->findAlert($connection));
        $this->insertHourly($newCountryGroup);

        $this->detect($this->createGroup(connection: $connection, hour: $nextHour, toolCalls: 1, countries: $this->createValueCounts([self::OTHER_COUNTRY])));

        $alert = $this->findAlert($connection);
        self::assertSame(ApiAlertState::Open, $alert->getState());
        $comparison = $alert->getEvidence()[self::EVIDENCE_COMPARISONS][0];
        self::assertSame([self::OTHER_COUNTRY], $comparison[self::EVIDENCE_OBSERVED]);
        self::assertEqualsCanonicalizing([self::KNOWN_COUNTRY, self::NEW_COUNTRY], $comparison['baseline']);
        $this->assertOwnerValues(
            alert: $alert,
            metric: TestApiAlertMetric::NewCountries,
            expectedPending: [self::OTHER_COUNTRY],
            expectedConfirmed: [self::NEW_COUNTRY],
        );
    }

    public function testNewCountryOfTheSameHourIsWrittenBeforeTheConfirmation(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeCountries();
        $this->detect($this->createGroup(connection: $connection, hour: $hour, countries: $this->createValueCounts([self::NEW_COUNTRY])));

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour,
            countries: $this->createValueCounts([self::NEW_COUNTRY, self::OTHER_COUNTRY]),
        ));

        $alert = $this->findAlert($connection);
        self::assertSame([self::NEW_COUNTRY, self::OTHER_COUNTRY], $alert->getEvidence()['countries']);
        self::assertSame(1, $alert->getOccurrences());
        self::assertSame([$alert->getId()], $this->getAlertNotifier()->ownerWarningAlertIds);
    }

    public function testAlertConfirmedDuringTheRunIsOpenAgainAfterANewCountry(): void
    {
        $connection = $this->createConnection();
        $hour = $this->createWindowHour();
        $this->createRuleSetting(ownerNotify: true);
        self::getContainer()->get(TestCallVolumeRule::class)->observeCountries();
        $this->detect($this->createGroup(connection: $connection, hour: $hour, countries: $this->createValueCounts([self::NEW_COUNTRY])));
        $alert = $this->findAlert($connection);
        $alertFactory = self::getContainer()->get(ApiAlertFactory::class);
        $confirmedEvidence = $alertFactory->createEvidenceFromAlert($alert)->withPendingValuesConfirmed();
        $this->changeAlertOnEvaluate($alert, [
            McpOAuthTestConfiguration::ALERT_COLUMN_OWNER_CONFIRMED_AT => AnzuApp::date()->format(self::DATETIME_FORMAT),
            McpOAuthTestConfiguration::ALERT_COLUMN_EVIDENCE => json_encode($alertFactory->createEvidenceData($confirmedEvidence), JSON_THROW_ON_ERROR),
        ]);

        $this->detect($this->createGroup(
            connection: $connection,
            hour: $hour->modify('+1 hour'),
            countries: $this->createValueCounts([self::OTHER_COUNTRY]),
        ));

        $reopened = $this->findAlert($connection);
        self::assertSame(ApiAlertState::Open, $reopened->getState());
        $this->assertOwnerValues(
            alert: $reopened,
            metric: TestApiAlertMetric::NewCountries,
            expectedPending: [self::OTHER_COUNTRY],
            expectedConfirmed: [self::NEW_COUNTRY],
        );
        self::assertSame([$alert->getId(), $alert->getId()], $this->getAlertNotifier()->ownerWarningAlertIds);
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Error, message: ApiAlertDetectionFacade::LOG_MESSAGE_FINDING_FAILED);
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

    public function testLostLockStopsTheChannel(): void
    {
        $this->foreignLock = new LockFactory(new RedisStore(self::getContainer()->get(self::APP_REDIS_SERVICE_ID)))
            ->createLock(ResourceLocker::REDIS_LOCK_PREFIX . ApiUsageProcessLock::LOCK_NAME, ApiUsageProcessLock::LOCK_TTL_SECONDS);
        self::assertTrue($this->foreignLock->acquire());

        $this->detect(...$this->createBatchGroups(ApiAlertDetectionFacade::BATCH_SIZE + 1, $this->createWindowHour()));

        self::assertSame(ApiAlertDetectionFacade::BATCH_SIZE, $this->countAlerts());
        $this->assertWarningLoggedOnce(ApiAlertDetectionFacade::LOG_MESSAGE_LOCK_LOST, ['channel' => ApiLogChannel::Mcp->value]);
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

    private function insertKnownCountry(McpConnection $connection, DateTimeImmutable $windowFrom, string $firstHourOffset = '-8 days'): void
    {
        $this->insertHourly($this->createGroup(
            connection: $connection,
            hour: $windowFrom->modify($firstHourOffset),
            toolCalls: 1,
            countries: $this->createValueCounts([self::KNOWN_COUNTRY]),
        ));
    }

    private function confirmAlert(AbstractApiAlert $alert): void
    {
        self::getContainer()->get(ApiAlertManager::class)->markOwnerNotified($alert);
        $dto = new ApiAlertOwnerConfirmDto();
        $dto->lockingVersion = $alert->getLockingVersion();
        self::getContainer()->get(ApiAlertFacade::class)->confirmByOwner(alert: $alert, dto: $dto, user: $alert->getUser());
    }

    /**
     * @param array<string, string> $columns
     */
    private function changeAlertOnEvaluate(AbstractApiAlert $alert, array $columns): void
    {
        self::getContainer()->get(TestCallVolumeRule::class)->runOnEvaluate(fn () => $this->changeStoredAlert($alert, $columns));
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

    private function revokeOnAlertPersist(): void
    {
        $this->getEntityManager()->getEventManager()->addEventListener(
            Events::prePersist,
            new readonly class($this->getDbalConnection()) {
                public function __construct(
                    private Connection $connection,
                ) {
                }

                public function prePersist(PrePersistEventArgs $args): void
                {
                    $alert = $args->getObject();
                    if (false === $alert instanceof AbstractApiAlert) {
                        return;
                    }
                    McpOAuthTestConfiguration::revokePersonalAccessToken($this->connection, $alert->getCredentialId());
                }
            },
        );
    }

    private function revokeAndResolveAfterAlertPersist(): void
    {
        $this->getEntityManager()->getEventManager()->addEventListener(
            Events::postPersist,
            new readonly class($this->getDbalConnection()) {
                public function __construct(
                    private Connection $connection,
                ) {
                }

                public function postPersist(PostPersistEventArgs $args): void
                {
                    $alert = $args->getObject();
                    if (false === $alert instanceof AbstractApiAlert) {
                        return;
                    }
                    McpOAuthTestConfiguration::revokePersonalAccessToken($this->connection, $alert->getCredentialId());
                    $this->connection->update(
                        table: McpOAuthTestConfiguration::ALERT_TABLE,
                        data: [
                            McpOAuthTestConfiguration::ALERT_COLUMN_STATUS => ApiAlertStatus::Resolved->value,
                            McpOAuthTestConfiguration::ALERT_COLUMN_RESOLUTION => ApiAlertResolution::Disconnected->value,
                            McpOAuthTestConfiguration::ALERT_COLUMN_RESOLVED_AT => AnzuApp::date(),
                            McpOAuthTestConfiguration::ALERT_COLUMN_RESOLVED_BY_ID => UserFixtures::SUPER_ADMIN_ID,
                            McpOAuthTestConfiguration::ALERT_COLUMN_LOCKING_VERSION => $alert->getLockingVersion() + 1,
                        ],
                        criteria: ['id' => $alert->getId()],
                        types: [McpOAuthTestConfiguration::ALERT_COLUMN_RESOLVED_AT => Types::DATETIME_IMMUTABLE],
                    );
                }
            },
        );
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
        return empty($values) ? [] : [['metric' => $metric->value, 'values' => $values]];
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
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Warning, message: ApiAlertDetectionFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED);
        self::assertSame([], $this->getAlertNotifier()->autoDisconnectedAlertIds);
        self::assertSame([], $this->getConnectionRecords(ApiLogConnectionOperation::AutoRevoked));
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function getConnectionRecords(ApiLogConnectionOperation $operation): array
    {
        return array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => $operation->value === $record[ApiLog::FIELD_OPERATION],
        ) |> array_values(...);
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
}
