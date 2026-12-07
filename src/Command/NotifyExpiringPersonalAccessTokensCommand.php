<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Command;

use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use DateTimeImmutable;
use Doctrine\Common\Collections\Collection;
use Symfony\Component\Console\Attribute\AsCommand;

/**
 * @extends AbstractNotifyExpiringCommand<AbstractPersonalAccessToken>
 */
#[AsCommand(
    'anzu:personal-access-token:notify-expiring',
    'Notify owners of personal access tokens expiring in 7 days or in 1 day.'
)]
final class NotifyExpiringPersonalAccessTokensCommand extends AbstractNotifyExpiringCommand
{
    public function __construct(
        private readonly PersonalAccessTokenRepository $personalAccessTokenRepo,
        private readonly PersonalAccessTokenExpiryNotifierInterface $expiryNotifier,
    ) {
        parent::__construct();
    }

    protected function findAllExpiringBetween(DateTimeImmutable $from, DateTimeImmutable $until): Collection
    {
        return $this->personalAccessTokenRepo->findAllActiveExpiringBetween(from: $from, until: $until);
    }

    /**
     * @param AbstractPersonalAccessToken $expiring
     */
    protected function notifyExpiring(object $expiring, int $daysRemaining): bool
    {
        return $this->expiryNotifier->notifyExpiring($expiring, $daysRemaining);
    }
}
