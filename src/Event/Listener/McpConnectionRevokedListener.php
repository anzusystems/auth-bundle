<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Event\Listener;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * Runs before the listeners of the host application, so their failure cannot leave the alerts of the connection open.
 */
#[AsEventListener(event: McpConnectionRevokedEvent::class, priority: 10)]
final readonly class McpConnectionRevokedListener
{
    public function __construct(
        private ApiAlertRevocationFacade $revocationFacade,
    ) {
    }

    public function __invoke(McpConnectionRevokedEvent $event): void
    {
        $this->revocationFacade->process($event->revocation);
    }
}
