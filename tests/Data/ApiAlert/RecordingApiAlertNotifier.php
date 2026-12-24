<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleChange;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Symfony\Contracts\Service\ResetInterface;

final class RecordingApiAlertNotifier implements ApiAlertNotifierInterface, ResetInterface
{
    /**
     * @var list<int>
     */
    public private(set) array $escalatedAlertIds = [];

    /**
     * @var list<int>
     */
    public private(set) array $autoDisconnectedAlertIds = [];

    /**
     * @var list<int>
     */
    public private(set) array $autoDisconnectFailedAlertIds = [];

    /**
     * @var list<int>
     */
    public private(set) array $connectionRevokedAlertIds = [];

    /**
     * @var list<int>
     */
    public private(set) array $ownerWarningAlertIds = [];

    /**
     * @var list<array{rule: string, changes: list<ApiAlertRuleChange>, changedById: int}>
     */
    public private(set) array $ruleChanges = [];

    public function notifyEscalated(AbstractApiAlert $alert): void
    {
        $this->escalatedAlertIds[] = (int) $alert->getId();
    }

    public function notifyAutoDisconnected(AbstractApiAlert $alert): void
    {
        $this->autoDisconnectedAlertIds[] = (int) $alert->getId();
    }

    public function notifyAutoDisconnectFailed(AbstractApiAlert $alert): void
    {
        $this->autoDisconnectFailedAlertIds[] = (int) $alert->getId();
    }

    public function notifyConnectionRevoked(AbstractApiAlert $alert): void
    {
        $this->connectionRevokedAlertIds[] = (int) $alert->getId();
    }

    public function notifyOwnerWarning(AbstractApiAlert $alert): void
    {
        $this->ownerWarningAlertIds[] = (int) $alert->getId();
    }

    public function notifyRuleChanged(AbstractApiAlertRuleSetting $setting, array $changes, AnzuUser $changedBy): void
    {
        $this->ruleChanges[] = ['rule' => $setting->getRule(), 'changes' => $changes, 'changedById' => (int) $changedBy->getId()];
    }

    public function reset(): void
    {
        $this->escalatedAlertIds = [];
        $this->autoDisconnectedAlertIds = [];
        $this->autoDisconnectFailedAlertIds = [];
        $this->connectionRevokedAlertIds = [];
        $this->ownerWarningAlertIds = [];
        $this->ruleChanges = [];
    }
}
