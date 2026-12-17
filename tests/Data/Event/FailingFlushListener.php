<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Event;

use Doctrine\Bundle\DoctrineBundle\Attribute\AsDoctrineListener;
use Doctrine\ORM\Event\PreUpdateEventArgs;
use Doctrine\ORM\Events;
use RuntimeException;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Fails inside the transaction of the flush, so the write is rolled back and the entity manager closes as on a real
 * database error.
 */
#[AsDoctrineListener(event: Events::preUpdate)]
final class FailingFlushListener implements ResetInterface
{
    public const string FAILURE_MESSAGE = 'The flush failed.';

    private bool $armed = false;

    public function preUpdate(PreUpdateEventArgs $args): void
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
