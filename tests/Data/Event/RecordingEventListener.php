<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Event;

use AnzuSystems\AuthBundle\Event\ApiAlertAutoDisconnectedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertEscalatedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertOwnerNotifiedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertRuleSettingChangedEvent;
use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Contracts\Service\ResetInterface;

#[AsEventListener(event: McpConnectionRevokedEvent::class, method: 'record')]
#[AsEventListener(event: ApiAlertEscalatedEvent::class, method: 'record')]
#[AsEventListener(event: ApiAlertAutoDisconnectedEvent::class, method: 'record')]
#[AsEventListener(event: ApiAlertOwnerNotifiedEvent::class, method: 'record')]
#[AsEventListener(event: ApiAlertRuleSettingChangedEvent::class, method: 'record')]
final class RecordingEventListener implements ResetInterface
{
    /**
     * @var list<object>
     */
    private array $events = [];

    public function record(object $event): void
    {
        $this->events[] = $event;
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $class
     *
     * @return list<T>
     */
    public function getEvents(string $class): array
    {
        return array_values(array_filter($this->events, static fn (object $event): bool => $event instanceof $class));
    }

    public function reset(): void
    {
        $this->events = [];
    }
}
