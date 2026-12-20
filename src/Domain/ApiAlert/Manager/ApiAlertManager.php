<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Manager;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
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

    public function updateFromFinding(AbstractApiAlert $alert, AbstractApiAlert $found, bool $isNewerHour, bool $flush = true): AbstractApiAlert
    {
        $this->trackModification($alert);
        if ($alert->getOwnerConfirmedAt() instanceof DateTimeImmutable
            && ($this->hasNewListedValue(alert: $alert, found: $found) || $this->hasFullList($found))
        ) {
            $alert
                ->setOwnerConfirmedAt(null)
                ->setOwnerNotifiedAt(null)
            ;
        }
        if ($found->getSeverity()->getOrder() > $alert->getSeverity()->getOrder()) {
            $alert->setSeverity($found->getSeverity());
        }
        if ($found->getLastSeenAt() > $alert->getLastSeenAt()) {
            $alert->setLastSeenAt($found->getLastSeenAt());
        }
        if ($isNewerHour) {
            $alert->setOccurrences($alert->getOccurrences() + 1);
        }
        $alert
            ->setEvidence($found->getEvidence())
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

    public function hasNewListedValue(AbstractApiAlert $alert, AbstractApiAlert $found): bool
    {
        $storedValues = $this->collectListedValues($alert);

        return array_any(
            $this->collectListedValues($found),
            static fn (array $values, string $metric): bool => array_any(
                $values,
                static fn (?string $value): bool => false === in_array(needle: $value, haystack: $storedValues[$metric] ?? [], strict: true),
            ),
        );
    }

    /**
     * The further values of a full list were cut, a new one may be among them.
     */
    private function hasFullList(AbstractApiAlert $found): bool
    {
        return array_any(
            $this->collectListedValues($found),
            static fn (array $values): bool => count($values) >= ApiAlertEvidence::COMPARISON_VALUES_LIMIT,
        );
    }

    /**
     * @return array<string, list<string|null>> by metric, without the comparisons of numbers
     */
    private function collectListedValues(AbstractApiAlert $alert): array
    {
        $values = [];
        foreach ($alert->getEvidence()['comparisons'] ?? [] as $comparison) {
            if (is_array($comparison['observed'])) {
                $values[$comparison['metric']] = [...$values[$comparison['metric']] ?? [], ...$comparison['observed']];
            }
        }

        return $values;
    }
}
