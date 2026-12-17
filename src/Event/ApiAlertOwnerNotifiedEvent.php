<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Event;

use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use Symfony\Contracts\EventDispatcher\Event;

final class ApiAlertOwnerNotifiedEvent extends Event
{
    public function __construct(
        public readonly AbstractApiAlert $alert,
        public readonly bool $connectionRevoked,
    ) {
    }
}
