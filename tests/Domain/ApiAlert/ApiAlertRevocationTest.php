<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertResolveDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\ApiAlertNotificationFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestLeakRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use DateTimeImmutable;
use Doctrine\Persistence\ManagerRegistry;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;

final class ApiAlertRevocationTest extends AbstractControllerTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string REVOKE_COMMAND_NAME = 'anzu:personal-access-token:revoke';
    private const string ROTATED_LONG_AGO = '-1 day';
    private const string REVOCATION_ADMIN = 'admin';
    private const string REVOCATION_COMMAND = 'command';
    private const string REVOCATION_LEAK = 'leak';
    private const string REVOCATION_REUSE = 'reuse';
    private const string RULE_FAILURE_RESOLVE = 'resolve';
    private const string RULE_FAILURE_AUTO_DISCONNECT = 'autoDisconnect';
    private const string LEAK_SOURCE = 'example-paste';

    protected function tearDown(): void
    {
        $this->releaseUsageLock();

        parent::tearDown();
    }

    public function testRevocationRuleAlertIsCreatedOnce(): void
    {
        $connection = $this->createGrant()->getMcpConnection();
        $revocation = new McpConnectionRevocation(connection: $connection, cause: McpConnectionRevocationCause::createReuse());
        $revocationFacade = self::getContainer()->get(ApiAlertRevocationFacade::class);

        $revocationFacade->process($revocation);
        $revocationFacade->process($revocation);

        $alerts = $this->findAlertsOfRule(connection: $connection, rule: TestRevocationRule::CODE);
        self::assertCount(1, $alerts);
        self::assertSame(ApiAlertSeverity::High, $alerts[0]->getSeverity());
    }

    #[DataProvider('revokedOperationDataProvider')]
    public function testRevokedOperationCreatesNoAlert(McpConnectionRevocationCause $cause): void
    {
        $connection = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();

        self::getContainer()->get(ApiAlertRevocationFacade::class)->process(new McpConnectionRevocation(connection: $connection, cause: $cause));

        self::assertSame([], $this->findAlerts($connection));
        $this->assertLoggedMessageCount(expectedCount: 0, level: Level::Warning, message: ApiAlertNotificationFacade::LOG_MESSAGE_ESCALATED);
    }

    /**
     * @return iterable<string, array{cause: McpConnectionRevocationCause}>
     */
    public static function revokedOperationDataProvider(): iterable
    {
        yield 'revoked' => ['cause' => McpConnectionRevocationCause::createByUser()];
        yield 'revoked automatically' => ['cause' => McpConnectionRevocationCause::createAuto(rule: TestCallVolumeRule::CODE, alertId: 1)];
    }

    /**
     * @param array<string, string|null> $expectedLeakContext
     */
    #[DataProvider('escalationDataProvider')]
    public function testRevocationRuleAlertEscalates(
        McpConnectionRevocationCause $cause,
        string $expectedRule,
        array $expectedLeakContext,
    ): void {
        $connection = $this->createGrant()->getMcpConnection();

        self::getContainer()->get(ApiAlertRevocationFacade::class)->process(new McpConnectionRevocation(connection: $connection, cause: $cause));

        $alerts = $this->findAlerts($connection);
        self::assertCount(1, $alerts);
        self::assertSame($expectedRule, $alerts[0]->getRule());
        $evidence = $alerts[0]->getEvidence();
        self::assertNull($evidence['hour']);
        self::assertSame(self::HISTORY_DAYS, $evidence['historyDays']);
        self::assertEquals(
            [['metric' => $expectedRule, 'observed' => 1, 'baseline' => null, 'threshold' => 1]],
            $evidence['comparisons'],
        );
        self::assertSame([$alerts[0]->getId()], $this->getAlertNotifier()->escalatedAlertIds);
        $this->assertWarningLoggedOnce(ApiAlertNotificationFacade::LOG_MESSAGE_ESCALATED, [
            ...$this->createAlertLogContext(
                alertId: $alerts[0]->getId(),
                connection: $connection,
                severity: ApiAlertSeverity::High,
                rule: $expectedRule,
            ),
            ...$expectedLeakContext,
        ]);
    }

    /**
     * @return iterable<string, array{
     *     cause: McpConnectionRevocationCause,
     *     expectedRule: string,
     *     expectedLeakContext: array<string, string|null>,
     * }>
     */
    public static function escalationDataProvider(): iterable
    {
        yield 'reuse' => [
            'cause' => McpConnectionRevocationCause::createReuse(),
            'expectedRule' => TestRevocationRule::CODE,
            'expectedLeakContext' => [],
        ];
        yield 'leak' => [
            'cause' => McpConnectionRevocationCause::createLeak(
                new McpTokenLeak(origin: McpLeakedTokenOrigin::Github, tokenKind: McpTokenKind::RefreshToken, source: self::LEAK_SOURCE),
            ),
            'expectedRule' => TestLeakRevocationRule::CODE,
            'expectedLeakContext' => [
                McpTokenLeak::PARAM_ORIGIN => McpLeakedTokenOrigin::Github->value,
                McpTokenLeak::PARAM_SOURCE => self::LEAK_SOURCE,
                McpTokenLeak::PARAM_URL => null,
                McpTokenLeak::PARAM_TOKEN_KIND => McpTokenKind::RefreshToken->value,
            ],
        ];
    }

    public function testFindingForRevocation(): void
    {
        $finding = ApiAlertFinding::createForRevocation(TestLeakRevocationRule::CODE);

        self::assertNull($finding->severity);
        self::assertNull($finding->windowHour);
        self::assertSame(
            [['metric' => TestLeakRevocationRule::CODE, 'observed' => 1, 'baseline' => null, 'threshold' => 1]],
            array_map(get_object_vars(...), $finding->comparisons),
        );
    }

    #[DataProvider('closingDataProvider')]
    public function testRevocationClosesOpenAlerts(string $revocation, ApiAlertResolution $expectedResolution, ?int $expectedResolvedById): void
    {
        $connection = $this->revokeWithOpenAlert($revocation);

        $alerts = $this->findAlertsOfRule(connection: $connection, rule: TestCallVolumeRule::CODE);
        self::assertCount(1, $alerts);
        self::assertSame(ApiAlertStatus::Resolved, $alerts[0]->getStatus());
        self::assertSame($expectedResolution, $alerts[0]->getResolution());
        self::assertSame($expectedResolvedById, $alerts[0]->getResolvedBy()?->getId());
        self::assertNotNull($alerts[0]->getResolvedAt());
    }

    /**
     * @return iterable<string, array{revocation: string, expectedResolution: ApiAlertResolution, expectedResolvedById: int|null}>
     */
    public static function closingDataProvider(): iterable
    {
        yield 'revoked by an admin' => [
            'revocation' => self::REVOCATION_ADMIN,
            'expectedResolution' => ApiAlertResolution::Disconnected,
            'expectedResolvedById' => UserFixtures::SUPER_ADMIN_ID,
        ];
        yield 'revoked by the command' => [
            'revocation' => self::REVOCATION_COMMAND,
            'expectedResolution' => ApiAlertResolution::Disconnected,
            'expectedResolvedById' => null,
        ];
        yield 'leak' => [
            'revocation' => self::REVOCATION_LEAK,
            'expectedResolution' => ApiAlertResolution::AutoDisconnected,
            'expectedResolvedById' => null,
        ];
        yield 'reuse' => [
            'revocation' => self::REVOCATION_REUSE,
            'expectedResolution' => ApiAlertResolution::AutoDisconnected,
            'expectedResolvedById' => null,
        ];
    }

    public function testRevocationErrorIsLogged(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => new DateTimeImmutable(self::ROTATED_LONG_AGO)]);
        $connection = $this->getStoredGrant($grantId)->getMcpConnection();
        $this->createAlert(connection: $connection);
        $this->resetServicesBeforeArming();
        self::getContainer()->get(TestRevocationRule::class)->failOnce();

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        self::assertSame(
            McpOAuthException::ERROR_INVALID_GRANT,
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR)['error'],
        );
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
        $alerts = $this->findAlerts($connection);
        self::assertSame(
            [[TestCallVolumeRule::CODE, ApiAlertResolution::AutoDisconnected]],
            array_map(static fn (AbstractApiAlert $alert): array => [$alert->getRule(), $alert->getResolution()], $alerts),
        );
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertRevocationFacade::LOG_MESSAGE_REVOCATION_RULE_FAILED);
    }

    #[DataProvider('failingRevocationRuleDataProvider')]
    public function testFailingRevocationRuleDoesNotFailTheRevocation(string $revocation, ApiAlertResolution $expectedResolution): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $connection = $personalAccessToken->getMcpConnection();
        $otherAlertId = $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE)->getId();
        self::getContainer()->get(TestRevocationRule::class)->failOnce();

        if (StringHelper::isSame($revocation, self::RULE_FAILURE_RESOLVE)) {
            $alert = $this->createAlert(connection: $connection);
            $dto = new ApiAlertResolveDto();
            $dto->resolution = ApiAlertResolution::Disconnected;
            $dto->lockingVersion = $alert->getLockingVersion();
            self::getContainer()->get(ApiAlertFacade::class)->resolve(alert: $alert, dto: $dto, by: $this->getUser(UserFixtures::SUPER_ADMIN_ID));
        }
        if (StringHelper::isSame($revocation, self::RULE_FAILURE_AUTO_DISCONNECT)) {
            $this->createRuleSetting(autoDisconnect: true);
            $hour = $this->createWindowHour();
            $this->getEntityManager()->clear();
            $this->detectHour($hour, $this->createGroup(connection: $connection, hour: $hour));
        }

        $alerts = $this->findAlertsOfRule(connection: $connection, rule: TestCallVolumeRule::CODE);
        self::assertCount(1, $alerts);
        self::assertSame(ApiAlertStatus::Resolved, $alerts[0]->getStatus());
        self::assertSame($expectedResolution, $alerts[0]->getResolution());
        self::assertNotNull($this->getStoredToken((int) $personalAccessToken->getId())->getRevokedAt());
        self::assertCount(1, $this->getRevocationRecords());
        $otherAlert = array_find($this->findAlerts($connection), static fn (AbstractApiAlert $alert): bool => $otherAlertId === $alert->getId());
        self::assertSame(ApiAlertStatus::Resolved, $otherAlert?->getStatus());
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertRevocationFacade::LOG_MESSAGE_REVOCATION_RULE_FAILED);
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
    }

    /**
     * @return iterable<string, array{revocation: string, expectedResolution: ApiAlertResolution}>
     */
    public static function failingRevocationRuleDataProvider(): iterable
    {
        yield 'resolved as disconnected' => ['revocation' => self::RULE_FAILURE_RESOLVE, 'expectedResolution' => ApiAlertResolution::Disconnected];
        yield 'disconnected automatically' => [
            'revocation' => self::RULE_FAILURE_AUTO_DISCONNECT,
            'expectedResolution' => ApiAlertResolution::AutoDisconnected,
        ];
    }

    public function testFailedClosingOfTheAlertsKeepsTheRevocation(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $connection = $personalAccessToken->getMcpConnection();
        $this->createAlert(connection: $connection);
        self::getContainer()->get(FailingFlushListener::class)->arm();

        self::getContainer()->get(PersonalAccessTokenFacade::class)
            ->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser());

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertRevocationFacade::LOG_MESSAGE_CLOSING_FAILED);
        self::assertNotNull($this->getStoredToken($connection->id)->getRevokedAt());
        self::assertSame(ApiAlertStatus::Open, $this->findAlert($connection)->getStatus());
    }

    private function revokeWithOpenAlert(string $revocation): McpConnection
    {
        if (StringHelper::isSame($revocation, self::REVOCATION_REUSE)) {
            $grant = $this->createGrant();
            $this->createAlert(connection: $grant->getMcpConnection());
            self::getContainer()->get(McpOAuthGrantFacade::class)->revoke(grant: $grant, cause: McpConnectionRevocationCause::createReuse());

            return $grant->getMcpConnection();
        }
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $this->createAlert(connection: $personalAccessToken->getMcpConnection());
        $facade = self::getContainer()->get(PersonalAccessTokenFacade::class);
        if (StringHelper::isSame($revocation, self::REVOCATION_ADMIN)) {
            $facade->revoke(
                personalAccessToken: $personalAccessToken,
                cause: McpConnectionRevocationCause::createByUser($this->getUser(UserFixtures::SUPER_ADMIN_ID)),
            );
        }
        if (StringHelper::isSame($revocation, self::REVOCATION_LEAK)) {
            $facade->revoke(
                personalAccessToken: $personalAccessToken,
                cause: McpConnectionRevocationCause::createLeak(
                    new McpTokenLeak(origin: McpLeakedTokenOrigin::Public, tokenKind: McpTokenKind::PersonalAccessToken),
                ),
            );
        }
        if (StringHelper::isSame($revocation, self::REVOCATION_COMMAND)) {
            $commandTester = new CommandTester(new Application(self::$kernel)->find(self::REVOKE_COMMAND_NAME));
            self::assertSame(0, $commandTester->execute(['id' => (string) $personalAccessToken->getId()]));
        }

        return $personalAccessToken->getMcpConnection();
    }

    /**
     * @return list<AbstractApiAlert>
     */
    private function findAlertsOfRule(McpConnection $connection, string $rule): array
    {
        return array_filter(
            $this->findAlerts($connection),
            static fn (AbstractApiAlert $alert): bool => StringHelper::isSame($rule, $alert->getRule()),
        ) |> array_values(...);
    }
}
