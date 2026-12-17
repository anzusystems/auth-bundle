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
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

final readonly class ApiAlertRuleDtoFactory
{
    public function create(
        ApiLogChannel $channel,
        ApiAlertRuleInterface $rule,
        ApiAlertRuleConfig $config,
        ?AbstractApiAlertRuleSetting $setting,
        ApiAlertRuleCountsDto $counts,
    ): ApiAlertRuleDto {
        $definition = $rule->getDefinition();

        return new ApiAlertRuleDto(
            rule: $rule::getCode(),
            channel: $channel,
            severity: $definition->baseSeverity,
            editable: $definition->isEditable(),
            params: array_map(
                static fn (ApiAlertParamDefinition $paramDefinition): ApiAlertRuleParamDto => new ApiAlertRuleParamDto(
                    name: $paramDefinition->name,
                    value: $config->getParam($paramDefinition->name),
                    default: $paramDefinition->default,
                    min: $paramDefinition->min,
                    max: $paramDefinition->max,
                    unit: $paramDefinition->unit,
                    greaterThan: $paramDefinition->greaterThanParam,
                ),
                $definition->params,
            ),
            ownerNotify: $config->ownerNotify,
            ownerNotifyEditable: $definition->ownerNotify->isEditable(),
            autoDisconnect: $config->autoDisconnect,
            autoDisconnectEditable: $definition->autoDisconnect->isEditable(),
            counts30d: $counts,
            lockingVersion: $setting?->getLockingVersion(),
            modifiedAt: $setting?->getModifiedAt(),
            modifiedBy: $setting?->getModifiedBy(),
        );
    }
}
