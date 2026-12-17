<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleSwitch;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

interface ApiAlertRuleInterface
{
    public static function getCode(): string;

    public function getChannel(): ApiLogChannel;

    public function getBaseSeverity(): ApiAlertSeverity;

    /**
     * @return list<ApiAlertParamDefinition>
     */
    public function getParamDefinitions(): array;

    public function getOwnerNotify(): ApiAlertRuleSwitch;

    public function getAutoDisconnect(): ApiAlertRuleSwitch;
}
