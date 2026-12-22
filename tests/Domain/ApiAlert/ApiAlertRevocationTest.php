<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertResolveDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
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

    public function testFailingRevocationRuleDoesNotFailTheRevocation(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $connection = $personalAccessToken->getMcpConnection();
        $otherAlertId = $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE)->getId();
        self::getContainer()->get(TestRevocationRule::class)->failOnce();

        $alert = $this->createAlert(connection: $connection);
        $dto = new ApiAlertResolveDto();
        $dto->resolution = ApiAlertResolution::Disconnected;
        $dto->lockingVersion = $alert->getLockingVersion();
        self::getContainer()->get(ApiAlertFacade::class)->resolve(alert: $alert, dto: $dto, by: $this->getUser(UserFixtures::SUPER_ADMIN_ID));

        $alerts = $this->findAlertsOfRule(connection: $connection, rule: TestCallVolumeRule::CODE);
        self::assertCount(1, $alerts);
        self::assertSame(ApiAlertStatus::Resolved, $alerts[0]->getStatus());
        self::assertSame(ApiAlertResolution::Disconnected, $alerts[0]->getResolution());
        self::assertNotNull($this->getStoredToken((int) $personalAccessToken->getId())->getRevokedAt());
        self::assertCount(1, $this->getRevocationRecords());
        $otherAlert = array_find($this->findAlerts($connection), static fn (AbstractApiAlert $alert): bool => $otherAlertId === $alert->getId());
        self::assertSame(ApiAlertStatus::Resolved, $otherAlert?->getStatus());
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
