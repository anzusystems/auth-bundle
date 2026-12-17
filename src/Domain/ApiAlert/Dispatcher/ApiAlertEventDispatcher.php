<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Dispatcher;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Event\ApiAlertAutoDisconnectedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertEscalatedEvent;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Serializer;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Throwable;

final readonly class ApiAlertEventDispatcher
{
    public const string LOG_MESSAGE_LISTENER_FAILED = 'API alert event listener failed.';
    public const string LOG_MESSAGE_ESCALATED = 'API alert escalated.';
    public const string LOG_MESSAGE_AUTO_DISCONNECTED = 'API alert disconnected its connection automatically.';

    public function __construct(
        private EventDispatcherInterface $eventDispatcher,
        private Serializer $serializer,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * The alert is stored, so a failing listener must not stop the engine.
     */
    public function dispatch(object $event): void
    {
        try {
            $this->eventDispatcher->dispatch($event);
        } catch (Throwable $exception) {
            $this->logger->error(self::LOG_MESSAGE_LISTENER_FAILED, [
                'event' => $event::class,
                'exception' => $exception,
            ]);
        }
    }

    /**
     * @throws SerializerException
     */
    public function dispatchEscalated(AbstractApiAlert $alert, ?McpTokenLeak $leak = null): void
    {
        $this->logger->warning(self::LOG_MESSAGE_ESCALATED, $this->createAlertLogContext(alert: $alert, leak: $leak));
        $this->dispatch(new ApiAlertEscalatedEvent($alert));
    }

    /**
     * @throws SerializerException
     */
    public function dispatchAutoDisconnected(AbstractApiAlert $alert): void
    {
        $this->logger->warning(self::LOG_MESSAGE_AUTO_DISCONNECTED, $this->createAlertLogContext(alert: $alert, leak: null));
        $this->dispatch(new ApiAlertAutoDisconnectedEvent($alert));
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
