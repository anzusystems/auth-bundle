<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Notification;

use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;

final readonly class NoopMcpOAuthGrantNotifier implements McpOAuthGrantNotifierInterface
{
    public function notifyCreated(AbstractMcpOAuthGrant $grant): bool
    {
        return false;
    }

    public function notifyExpiring(AbstractMcpOAuthGrant $grant, int $daysRemaining): bool
    {
        return false;
    }
}
