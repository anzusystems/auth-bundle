<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Command;

use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;
use Doctrine\Common\Collections\Collection;
use Symfony\Component\Console\Attribute\AsCommand;

/**
 * @extends AbstractNotifyExpiringCommand<AbstractPersonalAccessToken>
 */
#[AsCommand(
    'anzu:personal-access-token:notify-expiring',
    'Notify owners of personal access tokens expiring in 7 days or in 1 day, of the ext channel also in 30 days.'
)]
final class NotifyExpiringPersonalAccessTokensCommand extends AbstractNotifyExpiringCommand
{
    private const int FIRST_NOTICE_DAYS = 30;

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
        if (false === in_array(needle: $daysRemaining, haystack: $this->getChannelNoticeDays($expiring->getChannel()), strict: true)) {
            return false;
        }

        return $this->expiryNotifier->notifyExpiring($expiring, $daysRemaining);
    }

    protected function getNoticeDays(): array
    {
        return [self::FIRST_NOTICE_DAYS, ...parent::getNoticeDays()];
    }

    /**
     * @return list<int>
     */
    private function getChannelNoticeDays(ApiLogChannel $channel): array
    {
        return match ($channel) {
            ApiLogChannel::Mcp => parent::getNoticeDays(),
            ApiLogChannel::Ext => $this->getNoticeDays(),
        };
    }
}
