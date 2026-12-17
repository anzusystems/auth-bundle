<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Event;

use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use RuntimeException;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Contracts\Service\ResetInterface;

#[AsEventListener(event: McpConnectionRevokedEvent::class)]
final class FailingMcpConnectionRevokedListener implements ResetInterface
{
    public const string FAILURE_MESSAGE = 'The listener of the host application failed.';

    private bool $armed = false;

    public function __invoke(McpConnectionRevokedEvent $event): void
    {
        if (false === $this->armed) {
            return;
        }
        $this->armed = false;

        throw new RuntimeException(self::FAILURE_MESSAGE);
    }

    public function arm(): void
    {
        $this->armed = true;
    }

    public function reset(): void
    {
        $this->armed = false;
    }
}
