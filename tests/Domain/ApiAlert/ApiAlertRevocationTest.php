<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestLeakRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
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
    private const string REVOCATION_ADMIN = 'admin';
    private const string REVOCATION_COMMAND = 'command';
    private const string REVOCATION_LEAK = 'leak';

    protected function tearDown(): void
    {
        $this->releaseUsageLock();

        parent::tearDown();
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
    }

    public function testLeakOfAnExtTokenStaysInItsChannel(): void
    {
        $personalAccessToken = $this->createToken(userId: UserFixtures::TOKEN_MANAGER_ID, channel: ApiLogChannel::Ext)->personalAccessToken;
        $connection = $personalAccessToken->getMcpConnection();

        self::getContainer()->get(PersonalAccessTokenFacade::class)->revoke(personalAccessToken: $personalAccessToken, cause: $this->createLeakCause());

        $alert = $this->findAlert($connection);
        self::assertSame(TestLeakRevocationRule::CODE, $alert->getRule());
        self::assertSame(ApiLogChannel::Ext, $alert->getChannel());
        self::assertEquals($connection, $alert->getMcpConnection());
        $details = self::getContainer()->get(PersonalAccessTokenRepository::class)->findAllConnectionDetailsByIds([$connection->id], AnzuApp::date());
        self::assertEquals($connection, $details->first()->connection);
        self::assertSame([ApiLogChannel::Ext->value], array_column($this->getRevocationRecords(), ApiLog::FIELD_CHANNEL));
    }

    public function testFailingRevocationRuleDoesNotFailTheRevocation(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $connection = $personalAccessToken->getMcpConnection();
        $this->createAlert(connection: $connection);
        self::getContainer()->get(TestRevocationRule::class)->failOnce();

        self::getContainer()->get(PersonalAccessTokenFacade::class)
            ->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser());

        $alerts = $this->findAlertsOfRule(connection: $connection, rule: TestCallVolumeRule::CODE);
        self::assertCount(1, $alerts);
        self::assertSame(ApiAlertStatus::Resolved, $alerts[0]->getStatus());
        self::assertSame(ApiAlertResolution::Disconnected, $alerts[0]->getResolution());
        self::assertNotNull($this->getStoredToken((int) $personalAccessToken->getId())->getRevokedAt());
        self::assertCount(1, $this->getRevocationRecords());
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertRevocationFacade::LOG_MESSAGE_REVOCATION_RULE_FAILED);
        self::assertSame([], $this->getAlertNotifier()->escalatedAlertIds);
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
            $facade->revoke(personalAccessToken: $personalAccessToken, cause: $this->createLeakCause());
        }
        if (StringHelper::isSame($revocation, self::REVOCATION_COMMAND)) {
            $commandTester = new CommandTester(new Application(self::$kernel)->find(self::REVOKE_COMMAND_NAME));
            self::assertSame(0, $commandTester->execute(['id' => (string) $personalAccessToken->getId()]));
        }

        return $personalAccessToken->getMcpConnection();
    }

    private function createLeakCause(): McpConnectionRevocationCause
    {
        return McpConnectionRevocationCause::createLeak(
            new McpTokenLeak(origin: McpLeakedTokenOrigin::Public, tokenKind: McpTokenKind::PersonalAccessToken),
        );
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
