<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;

final readonly class ApiAlertRuleDefinition
{
    /**
     * @param list<ApiAlertParamInterface> $params
     * @param list<string> $historyOperations the tools whose calls a window rule reads in the history hours
     * @param bool $ownerConfirmsIps the confirmation of the owner holds also only for the IP addresses of the evidence
     */
    public function __construct(
        public ApiAlertSeverity $baseSeverity,
        public ApiAlertRuleSwitch $ownerNotify,
        public ApiAlertRuleSwitch $autoDisconnect,
        public array $params = [],
        public array $historyOperations = [],
        public bool $ownerConfirmsIps = false,
    ) {
    }

    public function isEditable(): bool
    {
        return false === empty($this->params) || $this->ownerNotify->isEditable() || $this->autoDisconnect->isEditable();
    }
}
