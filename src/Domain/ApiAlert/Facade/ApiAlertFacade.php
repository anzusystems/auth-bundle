<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOwnerConfirmDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertResolveDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\Entity\AnzuUser;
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
            $this->disconnect(alert: $alert, by: $by);
        }

        return $this->alertManager->resolve(alert: $alert, resolution: $resolution, by: $by, note: $dto->note);
    }

    /**
     * @throws NotFoundHttpException when the alert is not visible to the user
     * @throws ValidationException
     */
    public function confirmByOwner(AbstractApiAlert $alert, ApiAlertOwnerConfirmDto $dto, AnzuUser $user): AbstractApiAlert
    {
        if (false === $alert->getUser()->is($user) || false === $alert->getOwnerNotifiedAt() instanceof DateTimeImmutable) {
            throw new NotFoundHttpException();
        }
        $this->assertOpen($alert);
        $this->lock(alert: $alert, lockingVersion: $dto->lockingVersion);

        return $this->alertManager->confirmByOwner($alert);
    }

    private function disconnect(AbstractApiAlert $alert, AnzuUser $by): void
    {
        $connection = $alert->getMcpConnection();
        try {
            $this->connectionFacade->revoke(connection: $connection, cause: McpConnectionRevocationCause::createByUser($by));
        } catch (Throwable $exception) {
            $this->logger->error(self::LOG_MESSAGE_DISCONNECT_FAILED, [
                'alertId' => $alert->getId(),
                'credentialType' => $connection->authMethod->value,
                'credentialId' => $connection->id,
                'exception' => $exception,
            ]);

            throw new ServiceUnavailableHttpException(previous: $exception);
        }
        $this->alertManager->resolveAllOpenByConnection(connection: $connection, resolution: ApiAlertResolution::Disconnected, by: $by);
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
            $this->alertManager->getEntityManager()->lock($alert, LockMode::OPTIMISTIC, $lockingVersion);
        } catch (OptimisticLockException) {
            throw new ValidationException()->addFormattedError(self::FIELD_LOCKING_VERSION, self::ERROR_ENTITY_CHANGED);
        }
    }
}
