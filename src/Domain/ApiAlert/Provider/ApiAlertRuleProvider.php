<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Provider;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use Symfony\Component\DependencyInjection\ServiceLocator;

final readonly class ApiAlertRuleProvider
{
    public const string RULE_TAG = 'anzu_systems_auth.api_alert_rule';

    /**
     * @param ServiceLocator<ApiAlertRuleInterface> $rules
     */
    public function __construct(
        private ServiceLocator $rules,
    ) {
    }

    /**
     * @return list<ApiAlertWindowRuleInterface>
     */
    public function provideWindowRules(ApiLogChannel $channel): array
    {
        return array_filter(
            $this->provideRules($channel),
            static fn (ApiAlertRuleInterface $rule): bool => $rule instanceof ApiAlertWindowRuleInterface,
        ) |> array_values(...);
    }

    /**
     * @return list<ApiAlertRevocationRuleInterface>
     */
    public function provideRevocationRules(): array
    {
        return array_filter(
            $this->provideAllRules(),
            static fn (ApiAlertRuleInterface $rule): bool => $rule instanceof ApiAlertRevocationRuleInterface,
        ) |> array_values(...);
    }

    /**
     * @return list<ApiAlertRuleInterface> sorted naturally by code, so R2 comes before R10
     */
    public function provideRules(ApiLogChannel $channel): array
    {
        $rules = array_filter(
            $this->provideAllRules(),
            static fn (ApiAlertRuleInterface $rule): bool => $rule->getChannel()->is($channel),
        );
        usort($rules, static fn (ApiAlertRuleInterface $first, ApiAlertRuleInterface $second): int => strnatcmp($first::getCode(), $second::getCode()));

        return $rules;
    }

    public function provideRule(ApiLogChannel $channel, string $code): ?ApiAlertRuleInterface
    {
        if (false === $this->rules->has($code)) {
            return null;
        }
        $rule = $this->rules->get($code);
        if ($rule->getChannel()->isNot($channel)) {
            return null;
        }

        return $rule;
    }

    /**
     * @return list<ApiAlertRuleInterface>
     */
    private function provideAllRules(): array
    {
        $rules = [];
        foreach (array_keys($this->rules->getProvidedServices()) as $code) {
            if ($this->rules->has($code)) {
                $rules[] = $this->rules->get($code);
            }
        }

        return $rules;
    }
}
