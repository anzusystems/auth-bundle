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
    private const string EVIDENCE_IPS = 'evidence.ips';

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

    public function updateFromFinding(
        AbstractApiAlert $alert,
        AbstractApiAlert $found,
        bool $isNewerHour,
        bool $withIps,
        bool $flush = true,
    ): AbstractApiAlert {
        $this->trackModification($alert);
        if ($alert->getOwnerConfirmedAt() instanceof DateTimeImmutable
            && ($this->hasNewListedValue(alert: $alert, found: $found, withIps: $withIps) || $this->hasFullList($found, $withIps))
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

    public function hasNewListedValue(AbstractApiAlert $alert, AbstractApiAlert $found, bool $withIps): bool
    {
        $storedValues = $this->collectListedValues($alert, $withIps);

        return array_any(
            $this->collectListedValues($found, $withIps),
            static fn (array $values, string $metric): bool => array_any(
                $values,
                static fn (?string $value): bool => false === in_array(needle: $value, haystack: $storedValues[$metric] ?? [], strict: true),
            ),
        );
    }

    /**
     * The further values of a full list were cut, a new one may be among them.
     */
    private function hasFullList(AbstractApiAlert $found, bool $withIps): bool
    {
        return array_any(
            $this->collectListedValues($found, $withIps),
            static fn (array $values, string $key): bool => count($values) >= (self::EVIDENCE_IPS === $key
                ? ApiAlertEvidence::IPS_LIMIT
                : ApiAlertEvidence::COMPARISON_VALUES_LIMIT),
        );
    }

    /**
     * @return array<string, list<string|null>> by metric, without the comparisons of numbers; the IP addresses of the
     *     evidence under EVIDENCE_IPS
     */
    private function collectListedValues(AbstractApiAlert $alert, bool $withIps): array
    {
        $values = [];
        foreach ($alert->getEvidence()['comparisons'] ?? [] as $comparison) {
            if (is_array($comparison['observed'])) {
                $values[$comparison['metric']] = [...$values[$comparison['metric']] ?? [], ...$comparison['observed']];
            }
        }
        if ($withIps) {
            $values[self::EVIDENCE_IPS] = $alert->getEvidence()['ips'] ?? [];
        }

        return $values;
    }
}
