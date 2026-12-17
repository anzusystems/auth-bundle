<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Notification;

use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Serializer;
use Psr\Log\LoggerInterface;

final readonly class ApiAlertNotificationFacade
{
    public const string LOG_MESSAGE_ESCALATED = 'API alert escalated.';
    public const string LOG_MESSAGE_AUTO_DISCONNECTED = 'API alert disconnected its connection automatically.';

    public function __construct(
        private ApiAlertNotifierInterface $notifier,
        private Serializer $serializer,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * @throws SerializerException
     */
    public function notifyEscalated(AbstractApiAlert $alert, ?McpTokenLeak $leak = null): void
    {
        $this->logger->warning(self::LOG_MESSAGE_ESCALATED, $this->createAlertLogContext(alert: $alert, leak: $leak));
        $this->notifier->notifyCreated($alert);
    }

    /**
     * @throws SerializerException
     */
    public function notifyAutoDisconnected(AbstractApiAlert $alert): void
    {
        $this->logger->warning(self::LOG_MESSAGE_AUTO_DISCONNECTED, $this->createAlertLogContext(alert: $alert, leak: null));
        $this->notifier->notifyAutoDisconnected($alert);
    }

    /**
     * @return array<string, mixed>
     *
     * @throws SerializerException
     */
    private function createAlertLogContext(AbstractApiAlert $alert, ?McpTokenLeak $leak): array
    {
        $context = [
            'alertId' => $alert->getId(),
            'rule' => $alert->getRule(),
            'severity' => $alert->getSeverity()->value,
            'credentialType' => $alert->getCredentialType()->value,
            'credentialId' => $alert->getCredentialId(),
        ];
        if (null === $leak) {
            return $context;
        }
        /** @var array<string, mixed> $leakContext */
        $leakContext = $this->serializer->toArray($leak);

        return [...$context, ...$leakContext];
    }
}
