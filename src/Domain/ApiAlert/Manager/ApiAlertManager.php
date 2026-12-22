<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Manager;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\Domain\AbstractManager;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Doctrine\Common\Collections\Collection;

final class ApiAlertManager extends AbstractManager
{
    public function __construct(
        private readonly ApiAlertRepository $alertRepository,
    ) {
    }

    public function create(AbstractApiAlert $alert, bool $flush = true): AbstractApiAlert
    {
        $this->trackCreation($alert);
        $this->entityManager->persist($alert);
        $this->flush($flush);

        return $alert;
    }

    /**
     * @param array<string, mixed> $evidence
     */
    public function updateFromFinding(
        AbstractApiAlert $alert,
        AbstractApiAlert $found,
        array $evidence,
        bool $isNewerHour,
        bool $isConfirmationLost,
        bool $flush = true,
    ): AbstractApiAlert {
        $this->trackModification($alert);
        if ($isConfirmationLost) {
            $alert
                ->setOwnerConfirmedAt(null)
                ->setOwnerNotifiedAt(null)
            ;
        }
        if ($found->getSeverity()->isHigherThan($alert->getSeverity())) {
            $alert->setSeverity($found->getSeverity());
        }
        if ($found->getLastSeenAt() > $alert->getLastSeenAt()) {
            $alert->setLastSeenAt($found->getLastSeenAt());
        }
        if ($isNewerHour) {
            $alert->setOccurrences($alert->getOccurrences() + 1);
        }
        $alert
            ->setEvidence($evidence)
            ->setCredentialName($found->getCredentialName())
            ->setCredentialClientId($found->getCredentialClientId())
        ;
        $this->flush($flush);

        return $alert;
    }

    public function resolve(
        AbstractApiAlert $alert,
        ApiAlertResolution $resolution,
        ?AnzuUser $by,
        ?string $note = null,
        bool $flush = true,
    ): AbstractApiAlert {
        $this->trackModification($alert);
        $alert
            ->setStatus(ApiAlertStatus::Resolved)
            ->setResolution($resolution)
            ->setResolvedAt(AnzuApp::date())
            ->setResolvedBy($by)
            ->setNote($note)
        ;
        $this->flush($flush);

        return $alert;
    }

    /**
     * Puts an open alert back after its resolve() was rolled back. It is also detached, because the EntityManager still holds
     * the rolled back values; a reload would fail on a closed one.
     */
    public function revertResolution(AbstractApiAlert $alert): void
    {
        $alert
            ->setStatus(ApiAlertStatus::Open)
            ->setResolution(null)
            ->setResolvedAt(null)
            ->setResolvedBy(null)
            ->setNote(null)
        ;
        $this->entityManager->detach($alert);
    }

    /**
     * @return Collection<int, AbstractApiAlert>
     */
    public function resolveAllOpenByConnection(McpConnection $connection, ApiAlertResolution $resolution, ?AnzuUser $by): Collection
    {
        $alerts = $this->alertRepository->findAllOpenByConnections([$connection]);
        foreach ($alerts as $alert) {
            $this->resolve(alert: $alert, resolution: $resolution, by: $by, flush: false);
        }
        $this->flush();

        return $alerts;
    }

    public function markOwnerNotified(AbstractApiAlert $alert, bool $flush = true): AbstractApiAlert
    {
        if ($alert->getOwnerNotifiedAt() instanceof DateTimeImmutable) {
            return $alert;
        }
        $this->trackModification($alert);
        $alert->setOwnerNotifiedAt(AnzuApp::date());
        $this->flush($flush);

        return $alert;
    }

    public function confirmByOwner(AbstractApiAlert $alert, bool $flush = true): AbstractApiAlert
    {
        if ($alert->getOwnerConfirmedAt() instanceof DateTimeImmutable) {
            return $alert;
        }
        $this->trackModification($alert);
        $alert->setOwnerConfirmedAt(AnzuApp::date());
        $this->flush($flush);

        return $alert;
    }

    /**
     * Puts the alert back after its confirmByOwner() was rolled back, see revertResolution().
     */
    public function revertOwnerConfirmation(AbstractApiAlert $alert): void
    {
        $alert->setOwnerConfirmedAt(null);
        $this->entityManager->detach($alert);
    }
}
