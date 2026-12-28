<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\McpOAuth;

use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;

final class RecordingPersonalAccessTokenExpiryNotifier implements PersonalAccessTokenExpiryNotifierInterface
{
    /**
     * @var list<array{tokenId: int, daysRemaining: int}>
     */
    public private(set) array $expiringNotices = [];

    public function notifyExpiring(AbstractPersonalAccessToken $personalAccessToken, int $daysRemaining): bool
    {
        $this->expiringNotices[] = ['tokenId' => (int) $personalAccessToken->getId(), 'daysRemaining' => $daysRemaining];

        return true;
    }
}
