<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Command;

use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use DateTimeImmutable;
use Doctrine\Common\Collections\Collection;
use Symfony\Component\Console\Attribute\AsCommand;

/**
 * @extends AbstractNotifyExpiringCommand<AbstractMcpOAuthGrant>
 */
#[AsCommand(
    'anzu:mcp-oauth:notify-expiring',
    'Notify users whose MCP OAuth connections end in 7 days or in 1 day.'
)]
final class NotifyExpiringMcpOAuthGrantsCommand extends AbstractNotifyExpiringCommand
{
    public function __construct(
        private readonly McpOAuthGrantRepository $grantRepository,
        private readonly McpOAuthGrantNotifierInterface $grantNotifier,
    ) {
        parent::__construct();
    }

    protected function findAllExpiringBetween(DateTimeImmutable $from, DateTimeImmutable $until): Collection
    {
        return $this->grantRepository->findAllActiveExpiringBetween(from: $from, until: $until);
    }

    /**
     * @param AbstractMcpOAuthGrant $expiring
     */
    protected function notifyExpiring(object $expiring, int $daysRemaining): bool
    {
        return $this->grantNotifier->notifyExpiring($expiring, $daysRemaining);
    }
}
