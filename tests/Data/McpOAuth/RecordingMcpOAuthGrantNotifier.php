<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\McpOAuth;

use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;

final class RecordingMcpOAuthGrantNotifier implements McpOAuthGrantNotifierInterface
{
    /**
     * @var list<int>
     */
    public array $createdGrantIds = [];

    /**
     * @var list<array{grantId: int, daysRemaining: int}>
     */
    public array $expiringNotices = [];

    public function notifyCreated(AbstractMcpOAuthGrant $grant): bool
    {
        $this->createdGrantIds[] = (int) $grant->getId();

        return true;
    }

    public function notifyExpiring(AbstractMcpOAuthGrant $grant, int $daysRemaining): bool
    {
        $this->expiringNotices[] = ['grantId' => (int) $grant->getId(), 'daysRemaining' => $daysRemaining];

        return true;
    }
}
