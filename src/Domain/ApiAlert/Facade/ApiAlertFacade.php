<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOwnerConfirmDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertResolveDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use DateTimeImmutable;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\OptimisticLockException;
use LogicException;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

/**
 * Checks no permissions: the host application decides who may call it and passes the acting user.
 */
final readonly class ApiAlertFacade
{
    public const string ERROR_NOT_OPEN = 'api_alert_not_open';
    public const string ERROR_ENTITY_CHANGED = 'entity_changed_meantime';
    public const string FIELD_STATUS = 'status';
    public const string FIELD_LOCKING_VERSION = 'lockingVersion';
    public const string LOG_MESSAGE_DISCONNECT_FAILED = 'API alert disconnect failed.';

    public function __construct(
        private Validator $validator,
        private ApiAlertManager $alertManager,
        private ApiAlertFactory $alertFactory,
        private ApiAlertConnectionFacade $connectionFacade,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * @throws ValidationException
     * @throws ServiceUnavailableHttpException when the connection could not be revoked; the alert stays open
     */
    public function resolve(AbstractApiAlert $alert, ApiAlertResolveDto $dto, AnzuUser $by): AbstractApiAlert
    {
        $this->validator->validate($dto);
        $resolution = $dto->resolution ?? throw new LogicException('A validated API alert resolution is set.');
        $this->assertOpen($alert);
        $this->lock(alert: $alert, lockingVersion: $dto->lockingVersion);
        if ($resolution->is(ApiAlertResolution::Disconnected)) {
            $this->disconnect(alert: $alert, by: $by, note: $dto->note);

            return $alert;
        }
        try {
            return $this->alertManager->resolve(alert: $alert, resolution: $resolution, by: $by, note: $dto->note);
        } catch (OptimisticLockException) {
            $this->alertManager->revertResolution($alert);

            throw $this->createEntityChangedException();
        }
    }

    /**
     * @throws NotFoundHttpException when the alert is not visible to the user
     * @throws ValidationException
     * @throws SerializerException
     */
    public function confirmByOwner(AbstractApiAlert $alert, ApiAlertOwnerConfirmDto $dto, AnzuUser $user): AbstractApiAlert
    {
        if (false === $alert->getUser()->is($user) || false === $alert->getOwnerNotifiedAt() instanceof DateTimeImmutable) {
            throw new NotFoundHttpException();
        }
        $this->assertOpen($alert);
        $this->lock(alert: $alert, lockingVersion: $dto->lockingVersion);
        $storedEvidence = $alert->getEvidence();
        $confirmedEvidence = $this->alertFactory->createEvidenceFromAlert($alert)->withPendingValuesConfirmed();
        try {
            return $this->alertManager->confirmByOwner(
                alert: $alert,
                evidence: $this->alertFactory->createEvidenceData($confirmedEvidence),
            );
        } catch (OptimisticLockException) {
            $this->alertManager->revertOwnerConfirmation(alert: $alert, evidence: $storedEvidence);

            throw $this->createEntityChangedException();
        }
    }

    private function disconnect(AbstractApiAlert $alert, AnzuUser $by, ?string $note): void
    {
        $connection = $alert->getMcpConnection();
        try {
            $revokedCredential = $this->storeDisconnect(alert: $alert, connection: $connection, by: $by, note: $note);
        } catch (Throwable $exception) {
            $this->alertManager->revertResolution($alert);
            if ($exception instanceof OptimisticLockException) {
                throw $this->createEntityChangedException();
            }
            $this->logger->error(self::LOG_MESSAGE_DISCONNECT_FAILED, [
                'alertId' => $alert->getId(),
                ...$connection->toLogContext(),
                'exception' => $exception,
            ]);

            throw new ServiceUnavailableHttpException(previous: $exception);
        }
        if (null === $revokedCredential) {
            return;
        }
        $this->connectionFacade->recordRevocation(credential: $revokedCredential, cause: McpConnectionRevocationCause::createByUser($by));
    }

    /**
     * The connection goes before the alert, as in the automatic disconnect: with the opposite order the two transactions
     * could wait for each other. A change of the alert meanwhile rolls the revocation back.
     *
     * @return AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null the credential revoked by this call
     *
     * @throws Throwable
     */
    private function storeDisconnect(
        AbstractApiAlert $alert,
        McpConnection $connection,
        AnzuUser $by,
        ?string $note,
    ): AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null {
        $this->alertManager->beginTransaction();
        try {
            $revokedCredential = $this->connectionFacade->storeRevocation($connection);
            $this->alertManager->resolve(alert: $alert, resolution: ApiAlertResolution::Disconnected, by: $by, note: $note);
            $this->alertManager->resolveAllOpenByConnection(connection: $connection, resolution: ApiAlertResolution::Disconnected, by: $by);
        } catch (Throwable $exception) {
            $this->alertManager->rollback();

            throw $exception;
        }
        $this->alertManager->commit();

        return $revokedCredential;
    }

    private function assertOpen(AbstractApiAlert $alert): void
    {
        if ($alert->isOpen()) {
            return;
        }

        throw new ValidationException()->addFormattedError(self::FIELD_STATUS, self::ERROR_NOT_OPEN);
    }

    private function lock(AbstractApiAlert $alert, int $lockingVersion): void
    {
        try {
            $this->alertManager->getEntityManager()->lock(entity: $alert, lockMode: LockMode::OPTIMISTIC, lockVersion: $lockingVersion);
        } catch (OptimisticLockException) {
            throw $this->createEntityChangedException();
        }
    }

    private function createEntityChangedException(): ValidationException
    {
        return new ValidationException()->addFormattedError(self::FIELD_LOCKING_VERSION, self::ERROR_ENTITY_CHANGED);
    }
}
