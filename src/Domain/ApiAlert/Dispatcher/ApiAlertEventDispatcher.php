<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Dispatcher;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Throwable;

final readonly class ApiAlertEventDispatcher
{
    public const string LOG_MESSAGE_LISTENER_FAILED = 'API alert event listener failed.';

    public function __construct(
        private EventDispatcherInterface $eventDispatcher,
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
}
