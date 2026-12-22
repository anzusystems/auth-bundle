<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertListedValues;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOwnerConfirmDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertResolveDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\Entity\User;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Event\PersonalAccessTokenLoadListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use Doctrine\Persistence\ManagerRegistry;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

final class ApiAlertFacadeTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;

    private const string NOTE = 'Checked with the owner';
    private const string METRIC = TestApiAlertMetric::NewCountries->value;
    private const string CONNECTION_PERSONAL_ACCESS_TOKEN = 'personalAccessToken';
    private const string CONNECTION_GRANT = 'grant';
    private const string CONNECTION_PROTECTED_OWNER = 'protectedOwner';
    private const string REFUSAL_RESOLVED = 'resolved';
    private const string REFUSAL_OLD_VERSION = 'oldVersion';
    private const string REFUSAL_CHANGED_MEANWHILE = 'changedMeanwhile';

    public function testResolveOk(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $alert = $this->createAlert(connection: $connection);
        $otherAlert = $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE);

        $this->getFacade()->resolve(
            alert: $alert,
            dto: $this->createResolveDto(alert: $alert, resolution: ApiAlertResolution::Ok, note: '  ' . self::NOTE . '  '),
            by: $this->getAdmin(),
        );

        $resolved = $this->findStoredAlert($alert);
        self::assertSame(ApiAlertStatus::Resolved, $resolved->getStatus());
        self::assertSame(ApiAlertResolution::Ok, $resolved->getResolution());
        self::assertSame(UserFixtures::SUPER_ADMIN_ID, $resolved->getResolvedBy()?->getId());
        self::assertNotNull($resolved->getResolvedAt());
        self::assertSame(self::NOTE, $resolved->getNote());
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        self::assertSame(ApiAlertStatus::Open, $this->findStoredAlert($otherAlert)->getStatus());
    }

    #[DataProvider('disconnectDataProvider')]
    public function testResolveDisconnected(string $connectionState): void
    {
        $connection = $this->createConnection($connectionState);
        $alert = $this->createAlert(connection: $connection);
        $otherAlert = $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE);

        $this->getFacade()->resolve(
            alert: $alert,
            dto: $this->createResolveDto(alert: $alert, resolution: ApiAlertResolution::Disconnected, note: self::NOTE),
            by: $this->getAdmin(),
        );

        $records = array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => ApiLogConnectionOperation::Revoked->value === $record[ApiLog::FIELD_OPERATION]
                && [McpConnectionRevocationCause::PARAM_BY_USER_ID => UserFixtures::SUPER_ADMIN_ID] === $record[ApiLog::FIELD_PARAMS],
        );
        self::assertCount(1, $records);
        foreach ([$alert, $otherAlert] as $closedAlert) {
            $stored = $this->findStoredAlert($closedAlert);
            self::assertSame(ApiAlertResolution::Disconnected, $stored->getResolution());
            self::assertSame(UserFixtures::SUPER_ADMIN_ID, $stored->getResolvedBy()?->getId());
        }
        self::assertSame(self::NOTE, $this->findStoredAlert($alert)->getNote());
        self::assertTrue($this->isRevoked($connection));
    }

    /**
     * @return iterable<string, array{connectionState: string}>
     */
    public static function disconnectDataProvider(): iterable
    {
        yield 'personal access token' => ['connectionState' => self::CONNECTION_PERSONAL_ACCESS_TOKEN];
        yield 'grant' => ['connectionState' => self::CONNECTION_GRANT];
        yield 'protected owner' => ['connectionState' => self::CONNECTION_PROTECTED_OWNER];
    }

    #[DataProvider('failedDisconnectDataProvider')]
    public function testResolveDisconnectedFails(bool $isRevocationFailed): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $alert = $this->createAlert(connection: $connection);
        $dto = $this->createResolveDto(alert: $alert, resolution: ApiAlertResolution::Disconnected, note: self::NOTE);
        $admin = $this->getAdmin();
        if ($isRevocationFailed) {
            self::getContainer()->get(PersonalAccessTokenLoadListener::class)->failOnLoad();
        }
        if (false === $isRevocationFailed) {
            self::getContainer()->get(FailingFlushListener::class)->arm();
        }

        try {
            $this->getFacade()->resolve(alert: $alert, dto: $dto, by: $admin);
            self::fail('The failed revocation must stop the resolution.');
        } catch (ServiceUnavailableHttpException) {
        }

        $this->assertNotResolvedInMemory($alert);
        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        self::assertSame(ApiAlertStatus::Open, $this->findStoredAlert($alert)->getStatus());
        $this->assertNotRevoked($connection);
        $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Error, message: ApiAlertFacade::LOG_MESSAGE_DISCONNECT_FAILED);
    }

    /**
     * @return iterable<string, array{isRevocationFailed: bool}>
     */
    public static function failedDisconnectDataProvider(): iterable
    {
        yield 'write of the alert, which closes the entity manager' => ['isRevocationFailed' => false];
        yield 'revocation before the write of the alert' => ['isRevocationFailed' => true];
    }

    /**
     * @param array<string, list<string>> $expectedErrors
     */
    #[DataProvider('refusedResolveDataProvider')]
    public function testResolveIsRefused(ApiAlertResolution $resolution, ?string $refusal, array $expectedErrors): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $alert = $this->createAlert(
            connection: $connection,
            status: self::REFUSAL_RESOLVED === $refusal ? ApiAlertStatus::Resolved : ApiAlertStatus::Open,
            resolution: self::REFUSAL_RESOLVED === $refusal ? ApiAlertResolution::Ok : null,
        );
        $dto = $this->createResolveDto(alert: $alert, resolution: $resolution, note: self::NOTE);
        if (self::REFUSAL_OLD_VERSION === $refusal) {
            $dto->lockingVersion = $alert->getLockingVersion() - 1;
        }
        if (self::REFUSAL_CHANGED_MEANWHILE === $refusal) {
            $this->changeStoredAlert($alert);
        }

        try {
            $this->getFacade()->resolve(alert: $alert, dto: $dto, by: $this->getAdmin());
            self::fail('The resolution must be refused.');
        } catch (ValidationException $exception) {
            self::assertSame($expectedErrors, $exception->getFormattedErrors());
        }

        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        $this->assertNotRevoked($connection);
        if (self::REFUSAL_RESOLVED === $refusal) {
            return;
        }
        $this->assertNotResolvedInMemory($alert);
        self::assertSame(ApiAlertStatus::Open, $this->findStoredAlert($alert)->getStatus());
    }

    /**
     * @return iterable<string, array{resolution: ApiAlertResolution, refusal: string|null, expectedErrors: array<string, list<string>>}>
     */
    public static function refusedResolveDataProvider(): iterable
    {
        $row = ['resolution' => ApiAlertResolution::Disconnected, 'refusal' => null];
        $entityChanged = [ApiAlertFacade::FIELD_LOCKING_VERSION => [ApiAlertFacade::ERROR_ENTITY_CHANGED]];

        yield 'automatic disconnect' => [
            ...$row,
            'resolution' => ApiAlertResolution::AutoDisconnected,
            'expectedErrors' => ['resolution' => [ValidationException::ERROR_FIELD_INVALID]],
        ];
        yield 'resolved alert' => [
            ...$row,
            'refusal' => self::REFUSAL_RESOLVED,
            'expectedErrors' => [ApiAlertFacade::FIELD_STATUS => [ApiAlertFacade::ERROR_NOT_OPEN]],
        ];
        yield 'old locking version' => [...$row, 'refusal' => self::REFUSAL_OLD_VERSION, 'expectedErrors' => $entityChanged];
        yield 'alert changed after it was loaded' => [...$row, 'refusal' => self::REFUSAL_CHANGED_MEANWHILE, 'expectedErrors' => $entityChanged];
    }

    /**
     * @param class-string<Throwable>|null $expectedException
     * @param array<string, list<string>> $expectedErrors
     */
    #[DataProvider('confirmDataProvider')]
    public function testConfirmByOwner(
        int $userId,
        bool $isOwnerNotified,
        ?string $refusal,
        ?string $expectedException,
        array $expectedErrors,
    ): void {
        $connection = $this->createPersonalAccessTokenConnection();
        $alert = $this->createAlert(
            connection: $connection,
            status: self::REFUSAL_RESOLVED === $refusal ? ApiAlertStatus::Resolved : ApiAlertStatus::Open,
            resolution: self::REFUSAL_RESOLVED === $refusal ? ApiAlertResolution::Ok : null,
            ownerNotifiedAt: $isOwnerNotified ? AnzuApp::date() : null,
            pendingValues: [new ApiAlertListedValues(metric: self::METRIC, values: [self::OTHER_COUNTRY, null])],
            confirmedValues: [new ApiAlertListedValues(metric: self::METRIC, values: [self::COUNTRY])],
        );
        $storedEvidence = $alert->getEvidence();
        $dto = new ApiAlertOwnerConfirmDto();
        $dto->lockingVersion = $alert->getLockingVersion() - (self::REFUSAL_OLD_VERSION === $refusal ? 1 : 0);

        try {
            $this->getFacade()->confirmByOwner(alert: $alert, dto: $dto, user: $this->getUser($userId));
        } catch (NotFoundHttpException|ValidationException $exception) {
            self::assertSame($expectedException, $exception::class);
            self::assertSame($expectedErrors, $exception instanceof ValidationException ? $exception->getFormattedErrors() : []);
            self::assertNull($alert->getOwnerConfirmedAt());
            self::assertSame($storedEvidence, $alert->getEvidence());

            return;
        }

        self::assertNull($expectedException);
        $confirmed = $this->findStoredAlert($alert);
        self::assertNotNull($confirmed->getOwnerConfirmedAt());
        self::assertSame(ApiAlertStatus::Open, $confirmed->getStatus());
        self::assertSame([], $confirmed->getEvidence()[self::EVIDENCE_PENDING_VALUES]);
        self::assertSame([[self::EVIDENCE_METRIC => self::METRIC, self::EVIDENCE_VALUES => [self::OTHER_COUNTRY, null, self::COUNTRY]]], $confirmed->getEvidence()[self::EVIDENCE_CONFIRMED_VALUES]);
    }

    /**
     * @return iterable<string, array{
     *     userId: int,
     *     isOwnerNotified: bool,
     *     refusal: string|null,
     *     expectedException: class-string<Throwable>|null,
     *     expectedErrors: array<string, list<string>>,
     * }>
     */
    public static function confirmDataProvider(): iterable
    {
        $row = [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'isOwnerNotified' => true,
            'refusal' => null,
            'expectedException' => null,
            'expectedErrors' => [],
        ];

        yield 'notified owner' => $row;
        yield 'another user' => [...$row, 'userId' => UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, 'expectedException' => NotFoundHttpException::class];
        yield 'owner not notified' => [...$row, 'isOwnerNotified' => false, 'expectedException' => NotFoundHttpException::class];
        yield 'resolved alert' => [
            ...$row,
            'refusal' => self::REFUSAL_RESOLVED,
            'expectedException' => ValidationException::class,
            'expectedErrors' => [ApiAlertFacade::FIELD_STATUS => [ApiAlertFacade::ERROR_NOT_OPEN]],
        ];
        yield 'old locking version' => [
            ...$row,
            'refusal' => self::REFUSAL_OLD_VERSION,
            'expectedException' => ValidationException::class,
            'expectedErrors' => [ApiAlertFacade::FIELD_LOCKING_VERSION => [ApiAlertFacade::ERROR_ENTITY_CHANGED]],
        ];
    }

    private function assertNotResolvedInMemory(AbstractApiAlert $alert): void
    {
        self::assertTrue($alert->isOpen());
        self::assertNull($alert->getResolution());
        self::assertNull($alert->getResolvedAt());
        self::assertNull($alert->getResolvedBy());
        self::assertNull($alert->getNote());
    }

    private function assertNotRevoked(McpConnection $connection): void
    {
        self::assertNull($this->getStoredToken($connection->id)->getRevokedAt());
        self::assertNotContains(
            ApiLogConnectionOperation::Revoked->value,
            array_column($this->getSentApiLogRecords(ApiLogEvent::Connection), ApiLog::FIELD_OPERATION),
        );
    }

    private function createConnection(string $connectionState): McpConnection
    {
        if (self::CONNECTION_GRANT === $connectionState) {
            return $this->createGrant()->getMcpConnection();
        }
        $userId = self::CONNECTION_PROTECTED_OWNER === $connectionState ? UserFixtures::SUPER_ADMIN_ID : UserFixtures::TOKEN_MANAGER_ID;
        $personalAccessToken = $this->createToken($userId)->personalAccessToken;

        return $personalAccessToken->getMcpConnection();
    }

    private function createResolveDto(AbstractApiAlert $alert, ?ApiAlertResolution $resolution, ?string $note = null): ApiAlertResolveDto
    {
        $dto = new ApiAlertResolveDto();
        $dto->resolution = $resolution;
        $dto->note = $note;
        $dto->lockingVersion = $alert->getLockingVersion();

        return $dto;
    }

    private function isRevoked(McpConnection $connection): bool
    {
        $this->getEntityManager()->clear();
        if ($connection->authMethod->is(McpAuthMethod::OAuth)) {
            return null !== self::getContainer()->get(McpOAuthGrantRepository::class)->find($connection->id)?->getRevokedAt();
        }

        return null !== $this->getStoredToken($connection->id)->getRevokedAt();
    }

    private function findStoredAlert(AbstractApiAlert $alert): AbstractApiAlert
    {
        $this->getEntityManager()->clear();
        $stored = $this->getEntityManager()->find($alert::class, $alert->getId());
        self::assertInstanceOf(AbstractApiAlert::class, $stored);

        return $stored;
    }

    private function getAdmin(): User
    {
        return $this->getUser(UserFixtures::SUPER_ADMIN_ID);
    }

    private function getFacade(): ApiAlertFacade
    {
        return self::getContainer()->get(ApiAlertFacade::class);
    }
}
