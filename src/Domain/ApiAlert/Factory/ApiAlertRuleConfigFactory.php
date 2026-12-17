<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Factory;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Doctrine\Common\Collections\Collection;

/**
 * A stored value out of the current bounds or of an unknown parameter is ignored, so a changed rule definition of the
 * host application does not stop the detection.
 */
final readonly class ApiAlertRuleConfigFactory
{
    /**
     * @param array<array-key, mixed> $params stored or sent values
     */
    public function create(ApiAlertRuleInterface $rule, array $params, ?bool $ownerNotify, ?bool $autoDisconnect): ApiAlertRuleConfig
    {
        $definition = $rule->getDefinition();
        $values = [];
        foreach ($definition->params as $paramDefinition) {
            $values[$paramDefinition->name] = $this->resolveParam(definition: $paramDefinition, value: $params[$paramDefinition->name] ?? null);
        }

        return new ApiAlertRuleConfig(
            code: $rule::getCode(),
            params: $values,
            ownerNotify: $this->resolveSwitch(switch: $definition->ownerNotify, value: $ownerNotify),
            autoDisconnect: $this->resolveSwitch(switch: $definition->autoDisconnect, value: $autoDisconnect),
        );
    }

    /**
     * @param list<ApiAlertRuleInterface> $rules
     * @param Collection<int, AbstractApiAlertRuleSetting> $settings
     *
     * @return array<string, ApiAlertRuleConfig> by code
     */
    public function createAll(array $rules, Collection $settings): array
    {
        $configs = [];
        foreach ($rules as $rule) {
            $code = $rule::getCode();
            $setting = $settings->findFirst(
                static fn (int $key, AbstractApiAlertRuleSetting $setting): bool => StringHelper::isSame($setting->getRule(), $code),
            );
            $configs[$code] = $this->createFromSetting(rule: $rule, setting: $setting);
        }

        return $configs;
    }

    public function createFromSetting(ApiAlertRuleInterface $rule, ?AbstractApiAlertRuleSetting $setting): ApiAlertRuleConfig
    {
        return $this->create(
            rule: $rule,
            params: $setting?->getParams() ?? [],
            ownerNotify: $setting?->isOwnerNotify(),
            autoDisconnect: $setting?->isAutoDisconnect(),
        );
    }

    private function resolveParam(ApiAlertParamDefinition $definition, mixed $value): int
    {
        if (is_int($value) && $value >= $definition->min && $value <= $definition->max) {
            return $value;
        }

        return $definition->default;
    }

    private function resolveSwitch(ApiAlertRuleSwitch $switch, ?bool $value): bool
    {
        if ($switch->isEditable() && is_bool($value)) {
            return $value;
        }

        return $switch->isOnByDefault();
    }
}
