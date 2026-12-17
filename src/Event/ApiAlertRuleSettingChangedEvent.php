<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Event;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleChange;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Symfony\Contracts\EventDispatcher\Event;

final class ApiAlertRuleSettingChangedEvent extends Event
{
    /**
     * @param list<ApiAlertRuleChange> $changes
     */
    public function __construct(
        public readonly AbstractApiAlertRuleSetting $setting,
        public readonly array $changes,
        public readonly AnzuUser $changedBy,
    ) {
    }
}
