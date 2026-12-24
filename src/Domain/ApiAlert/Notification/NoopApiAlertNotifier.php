<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Notification;

use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\Contracts\Entity\AnzuUser;

final readonly class NoopApiAlertNotifier implements ApiAlertNotifierInterface
{
    public function notifyEscalated(AbstractApiAlert $alert): void
    {
    }

    public function notifyAutoDisconnected(AbstractApiAlert $alert): void
    {
    }

    public function notifyAutoDisconnectFailed(AbstractApiAlert $alert): void
    {
    }

    public function notifyConnectionRevoked(AbstractApiAlert $alert): void
    {
    }

    public function notifyOwnerWarning(AbstractApiAlert $alert): void
    {
    }

    public function notifyRuleChanged(AbstractApiAlertRuleSetting $setting, array $changes, AnzuUser $changedBy): void
    {
    }
}
