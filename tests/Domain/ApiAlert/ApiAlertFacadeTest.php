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
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\Entity\User;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Event\PersonalAccessTokenLoadListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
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
    private const string EVIDENCE_PENDING_VALUES = 'pendingValues';
    private const string EVIDENCE_CONFIRMED_VALUES = 'confirmedValues';
    private const string CONNECTION_PERSONAL_ACCESS_TOKEN = 'personalAccessToken';
    private const string CONNECTION_GRANT = 'grant';
    private const string CONNECTION_REVOKED = 'revoked';
    private const string CONNECTION_PROTECTED_OWNER = 'protectedOwner';
    private const string CONNECTION_DELETED = 'deleted';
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
    public function testResolveDisconnected(string $connectionState, bool $expectedRecord): void
    {
        $connection = $this->createConnection($connectionState);
        $alert = $this->createAlert(connection: $connection);
        $otherAlert = $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE);
        if (self::CONNECTION_DELETED === $connectionState) {
            $this->getDbalConnection()->delete(McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE, ['id' => $connection->id]);
            $this->getEntityManager()->clear();
            $alert = $this->findStoredAlert($alert);
        }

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
        self::assertCount($expectedRecord ? 1 : 0, $records);
        foreach ([$alert, $otherAlert] as $closedAlert) {
            $stored = $this->findStoredAlert($closedAlert);
            self::assertSame(ApiAlertResolution::Disconnected, $stored->getResolution());
            self::assertSame(UserFixtures::SUPER_ADMIN_ID, $stored->getResolvedBy()?->getId());
        }
        self::assertSame(self::NOTE, $this->findStoredAlert($alert)->getNote());
        if (self::CONNECTION_DELETED === $connectionState) {
            return;
        }
        self::assertTrue($this->isRevoked($connection));
    }

    /**
     * @return iterable<string, array{connectionState: string, expectedRecord: bool}>
     */
    public static function disconnectDataProvider(): iterable
    {
        yield 'personal access token' => ['connectionState' => self::CONNECTION_PERSONAL_ACCESS_TOKEN, 'expectedRecord' => true];
        yield 'grant' => ['connectionState' => self::CONNECTION_GRANT, 'expectedRecord' => true];
        yield 'revoked personal access token' => ['connectionState' => self::CONNECTION_REVOKED, 'expectedRecord' => false];
        yield 'protected owner' => ['connectionState' => self::CONNECTION_PROTECTED_OWNER, 'expectedRecord' => true];
        yield 'deleted connection' => ['connectionState' => self::CONNECTION_DELETED, 'expectedRecord' => false];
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
        yield 'revocation after the write of the alert' => ['isRevocationFailed' => true];
    }

    /**
     * @param array<string, list<string>> $expectedErrors
     */
    #[DataProvider('refusedResolveDataProvider')]
    public function testResolveIsRefused(?ApiAlertResolution $resolution, string $note, ?string $refusal, array $expectedErrors): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $alert = $this->createAlert(
            connection: $connection,
            status: self::REFUSAL_RESOLVED === $refusal ? ApiAlertStatus::Resolved : ApiAlertStatus::Open,
            resolution: self::REFUSAL_RESOLVED === $refusal ? ApiAlertResolution::Ok : null,
        );
        $dto = $this->createResolveDto(alert: $alert, resolution: $resolution, note: $note);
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
     * @return iterable<string, array{resolution: ApiAlertResolution|null, note: string, refusal: string|null, expectedErrors: array<string, list<string>>}>
     */
    public static function refusedResolveDataProvider(): iterable
    {
        $row = ['resolution' => ApiAlertResolution::Ok, 'note' => self::NOTE, 'refusal' => null];
        $invalidResolution = ['resolution' => [ValidationException::ERROR_FIELD_INVALID]];

        yield 'automatic disconnect' => [...$row, 'resolution' => ApiAlertResolution::AutoDisconnected, 'expectedErrors' => $invalidResolution];
        yield 'missing resolution' => [...$row, 'resolution' => null, 'expectedErrors' => $invalidResolution];
        yield 'note over the limit' => [
            ...$row,
            'note' => str_repeat('a', AbstractApiAlert::NOTE_MAX_LENGTH + 1),
            'expectedErrors' => ['note' => [ValidationException::ERROR_FIELD_LENGTH_MAX]],
        ];
        foreach ([ApiAlertResolution::Ok, ApiAlertResolution::Disconnected] as $resolution) {
            $resolutionRow = [...$row, 'resolution' => $resolution];
            $entityChanged = [ApiAlertFacade::FIELD_LOCKING_VERSION => [ApiAlertFacade::ERROR_ENTITY_CHANGED]];

            yield sprintf('resolved alert, %s', $resolution->value) => [
                ...$resolutionRow,
                'refusal' => self::REFUSAL_RESOLVED,
                'expectedErrors' => [ApiAlertFacade::FIELD_STATUS => [ApiAlertFacade::ERROR_NOT_OPEN]],
            ];
            yield sprintf('old locking version, %s', $resolution->value) => [
                ...$resolutionRow,
                'refusal' => self::REFUSAL_OLD_VERSION,
                'expectedErrors' => $entityChanged,
            ];
            yield sprintf('alert changed after it was loaded, %s', $resolution->value) => [
                ...$resolutionRow,
                'refusal' => self::REFUSAL_CHANGED_MEANWHILE,
                'expectedErrors' => $entityChanged,
            ];
        }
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
            pendingValues: [new ApiAlertListedValues(metric: self::METRIC, values: ['HU', null])],
            confirmedValues: [new ApiAlertListedValues(metric: self::METRIC, values: ['SK'])],
        );
        $storedEvidence = $alert->getEvidence();
        $dto = new ApiAlertOwnerConfirmDto();
        $dto->lockingVersion = $alert->getLockingVersion() - (self::REFUSAL_OLD_VERSION === $refusal ? 1 : 0);
        if (self::REFUSAL_CHANGED_MEANWHILE === $refusal) {
            $this->changeStoredAlert($alert);
        }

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
        self::assertSame([['metric' => self::METRIC, 'values' => ['HU', null, 'SK']]], $confirmed->getEvidence()[self::EVIDENCE_CONFIRMED_VALUES]);
    }

    public function testEvidenceStoredWithoutTheOwnerValuesIsConfirmed(): void
    {
        $alert = $this->createAlert(connection: $this->createPersonalAccessTokenConnection(), ownerNotifiedAt: AnzuApp::date());
        $oldEvidence = array_diff_key($alert->getEvidence(), [self::EVIDENCE_PENDING_VALUES => true, self::EVIDENCE_CONFIRMED_VALUES => true]);
        $alert->setEvidence($oldEvidence);
        $this->getEntityManager()->flush();
        $stored = $this->findStoredAlert($alert);
        self::assertArrayNotHasKey(self::EVIDENCE_PENDING_VALUES, $stored->getEvidence());
        $dto = new ApiAlertOwnerConfirmDto();
        $dto->lockingVersion = $stored->getLockingVersion();

        $this->getFacade()->confirmByOwner(alert: $stored, dto: $dto, user: $this->getUser(UserFixtures::TOKEN_MANAGER_ID));

        $confirmed = $this->findStoredAlert($stored);
        self::assertNotNull($confirmed->getOwnerConfirmedAt());
        self::assertSame([], $confirmed->getEvidence()[self::EVIDENCE_CONFIRMED_VALUES]);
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
        yield 'alert changed after it was loaded' => [
            ...$row,
            'refusal' => self::REFUSAL_CHANGED_MEANWHILE,
            'expectedException' => ValidationException::class,
            'expectedErrors' => [ApiAlertFacade::FIELD_LOCKING_VERSION => [ApiAlertFacade::ERROR_ENTITY_CHANGED]],
        ];
    }

    /**
     * Another process changes only the stored row, the loaded alert keeps its version.
     */
    private function changeStoredAlert(AbstractApiAlert $alert): void
    {
        $this->getEntityManager()->createQueryBuilder()
            ->update($alert::class, 'apiAlert')
            ->set('apiAlert.lockingVersion', 'apiAlert.lockingVersion + 1')
            ->where('apiAlert.id = :id')
            ->setParameter('id', $alert->getId())
            ->getQuery()
            ->execute()
        ;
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
        if (self::CONNECTION_REVOKED === $connectionState) {
            self::getContainer()->get(PersonalAccessTokenFacade::class)->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser());
        }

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
