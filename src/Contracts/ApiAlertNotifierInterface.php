<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleChange;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\Contracts\Entity\AnzuUser;

/**
 * Called after the alert or the rule setting is stored, so the implementation must not throw.
 */
interface ApiAlertNotifierInterface
{
    public function notifyEscalated(AbstractApiAlert $alert): void;

    public function notifyAutoDisconnected(AbstractApiAlert $alert): void;

    public function notifyAutoDisconnectFailed(AbstractApiAlert $alert): void;

    public function notifyConnectionRevoked(AbstractApiAlert $alert): void;

    public function notifyOwnerWarning(AbstractApiAlert $alert): void;

    /**
     * @param list<ApiAlertRuleChange> $changes
     */
    public function notifyRuleChanged(AbstractApiAlertRuleSetting $setting, array $changes, AnzuUser $changedBy): void;
}
