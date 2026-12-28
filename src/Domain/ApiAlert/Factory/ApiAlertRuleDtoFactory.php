<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Factory;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleCountsDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleParamDto;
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
                fn (ApiAlertParamInterface $param): ApiAlertRuleParamDto => $this->createParamDto(param: $param, config: $config),
                $definition->params,
            ),
            ownerNotify: $config->ownerNotify,
            ownerNotifyEditable: $definition->ownerNotify->isEditable(),
            ownerNotifyDefault: $definition->ownerNotify->isOnByDefault(),
            autoDisconnect: $config->autoDisconnect,
            autoDisconnectEditable: $definition->autoDisconnect->isEditable(),
            counts: $counts,
            lockingVersion: $setting?->getLockingVersion(),
            modifiedAt: $setting?->getModifiedAt(),
            modifiedBy: $setting?->getModifiedBy(),
        );
    }

    private function createParamDto(ApiAlertParamInterface $param, ApiAlertRuleConfig $config): ApiAlertRuleParamDto
    {
        $definition = $param->getDefinition();

        return new ApiAlertRuleParamDto(
            name: $param->value,
            value: $config->getParam($param),
            default: $definition->default,
            min: $definition->min,
            max: $definition->max,
            unit: $definition->unit,
            greaterThan: $definition->greaterThan?->value,
        );
    }
}
