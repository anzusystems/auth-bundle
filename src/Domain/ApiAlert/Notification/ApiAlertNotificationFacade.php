<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Notification;

use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use DateTimeImmutable;
use Psr\Log\LoggerInterface;

final readonly class ApiAlertNotificationFacade
{
    public const string LOG_MESSAGE_ESCALATED = 'API alert escalated.';
    public const string LOG_MESSAGE_AUTO_DISCONNECTED = 'API alert disconnected its connection automatically.';

    public function __construct(
        private ApiAlertNotifierInterface $notifier,
        private ApiAlertManager $alertManager,
        private LoggerInterface $logger,
    ) {
    }

    public function notifyEscalated(AbstractApiAlert $alert, ?McpTokenLeak $leak = null): void
    {
        $this->logger->warning(self::LOG_MESSAGE_ESCALATED, [...$this->createAlertLogContext($alert), ...$leak?->toArray() ?? []]);
        $this->notifier->notifyEscalated($alert);
    }

    public function notifyAutoDisconnected(AbstractApiAlert $alert): void
    {
        $this->alertManager->markOwnerNotified($alert);
        $this->logger->warning(self::LOG_MESSAGE_AUTO_DISCONNECTED, $this->createAlertLogContext($alert));
        $this->notifier->notifyAutoDisconnected($alert);
        $this->notifier->notifyConnectionRevoked($alert);
    }

    public function notifyConnectionRevoked(AbstractApiAlert $alert): void
    {
        $this->notifier->notifyConnectionRevoked($alert);
    }

    public function notifyOwnerWarning(AbstractApiAlert $alert): void
    {
        if ($alert->getOwnerNotifiedAt() instanceof DateTimeImmutable) {
            return;
        }
        $this->alertManager->markOwnerNotified($alert);
        $this->notifier->notifyOwnerWarning($alert);
    }

    /**
     * @return array<string, int|string|null>
     */
    private function createAlertLogContext(AbstractApiAlert $alert): array
    {
        return [
            'alertId' => $alert->getId(),
            'rule' => $alert->getRule(),
            'severity' => $alert->getSeverity()->value,
            'credentialType' => $alert->getCredentialType()->value,
            'credentialId' => $alert->getCredentialId(),
        ];
    }
}
