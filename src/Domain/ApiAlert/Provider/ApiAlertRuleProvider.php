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
    public const string RULE_TAG_CHANNEL = 'channel';

    /**
     * @param array<string, ServiceLocator<ApiAlertRuleInterface>> $rules by the channel value, each by the rule code
     */
    public function __construct(
        private array $rules,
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
    public function provideRevocationRules(ApiLogChannel $channel): array
    {
        return array_filter(
            $this->provideRules($channel),
            static fn (ApiAlertRuleInterface $rule): bool => $rule instanceof ApiAlertRevocationRuleInterface,
        ) |> array_values(...);
    }

    /**
     * @return list<ApiAlertRuleInterface> sorted naturally by code, so R2 comes before R10
     */
    public function provideRules(ApiLogChannel $channel): array
    {
        $locator = $this->findLocator($channel);
        if (null === $locator) {
            return [];
        }
        $rules = [];
        foreach (array_keys($locator->getProvidedServices()) as $code) {
            if ($locator->has($code)) {
                $rules[] = $locator->get($code);
            }
        }
        usort($rules, static fn (ApiAlertRuleInterface $first, ApiAlertRuleInterface $second): int => strnatcmp($first::getCode(), $second::getCode()));

        return $rules;
    }

    public function provideRule(ApiLogChannel $channel, string $code): ?ApiAlertRuleInterface
    {
        $locator = $this->findLocator($channel);
        if (null === $locator || false === $locator->has($code)) {
            return null;
        }

        return $locator->get($code);
    }

    /**
     * @return ServiceLocator<ApiAlertRuleInterface>|null null for a channel without rules
     */
    private function findLocator(ApiLogChannel $channel): ?ServiceLocator
    {
        return $this->rules[$channel->value] ?? null;
    }
}
