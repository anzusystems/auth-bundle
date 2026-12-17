<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Factory;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleCountsDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleParamDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;

final readonly class ApiAlertRuleDtoFactory
{
    public function create(
        ApiAlertRuleInterface $rule,
        ApiAlertRuleConfig $config,
        ?AbstractApiAlertRuleSetting $setting,
        ApiAlertRuleCountsDto $counts,
    ): ApiAlertRuleDto {
        $paramDefinitions = $rule->getParamDefinitions();
        $ownerNotify = $rule->getOwnerNotify();
        $autoDisconnect = $rule->getAutoDisconnect();

        return new ApiAlertRuleDto(
            rule: $rule::getCode(),
            channel: $rule->getChannel(),
            severity: $rule->getBaseSeverity(),
            editable: false === empty($paramDefinitions) || $ownerNotify->editable || $autoDisconnect->editable,
            params: array_map(
                static fn (ApiAlertParamDefinition $definition): ApiAlertRuleParamDto => new ApiAlertRuleParamDto(
                    name: $definition->name,
                    value: $config->getParam($definition->name),
                    default: $definition->default,
                    min: $definition->min,
                    max: $definition->max,
                    unit: $definition->unit,
                    greaterThan: $definition->greaterThanParam,
                ),
                $paramDefinitions,
            ),
            ownerNotify: $config->ownerNotify,
            ownerNotifyEditable: $ownerNotify->editable,
            autoDisconnect: $config->autoDisconnect,
            autoDisconnectEditable: $autoDisconnect->editable,
            counts30d: $counts,
            lockingVersion: $setting?->getLockingVersion(),
            modifiedAt: $setting?->getModifiedAt(),
            modifiedBy: $setting?->getModifiedBy(),
        );
    }
}
