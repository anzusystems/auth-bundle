<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;

interface McpOAuthGrantNotifierInterface
{
    /**
     * Called after the connection is stored, so the implementation must not throw.
     */
    public function notifyCreated(AbstractMcpOAuthGrant $grant): bool;

    /**
     * Notification windows of consecutive daily runs may overlap, the implementation
     * must be idempotent per ($grant, $daysRemaining) pair.
     */
    public function notifyExpiring(AbstractMcpOAuthGrant $grant, int $daysRemaining): bool;
}
