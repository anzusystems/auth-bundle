<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\DependencyInjection\Compiler;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Finder\ApiUsageHourlyFinder;
use LogicException;
use Symfony\Component\DependencyInjection\Argument\ServiceLocatorArgument;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

final class ApiAlertCompilerPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (false === $container->has(ApiAlertRuleProvider::class)) {
            return;
        }
        if (false === $container->has(ApiUsageHourlyFinder::class)) {
            throw new LogicException('The "api_alert" config section requires the hourly API usage summary: set "anzu_systems_common.api_log.usage_hourly_entity_class".');
        }
        $serviceIdsByChannel = [];
        foreach ($container->findTaggedServiceIds(ApiAlertRuleProvider::RULE_TAG) as $serviceId => $tags) {
            $serviceId = (string) $serviceId;
            $code = $this->resolveCode(container: $container, serviceId: $serviceId);
            foreach ($this->resolveChannels(serviceId: $serviceId, tags: $tags) as $channel) {
                if (isset($serviceIdsByChannel[$channel][$code])) {
                    throw new LogicException(sprintf(
                        'API alert rules "%s" and "%s" have the same code "%s" in the channel "%s".',
                        $serviceIdsByChannel[$channel][$code],
                        $serviceId,
                        $code,
                        $channel,
                    ));
                }
                $serviceIdsByChannel[$channel][$code] = $serviceId;
            }
        }
        $container->getDefinition(ApiAlertRuleProvider::class)->setArgument('$rules', array_map(
            static fn (array $serviceIdsByCode): ServiceLocatorArgument => new ServiceLocatorArgument(
                array_map(static fn (string $serviceId): Reference => new Reference($serviceId), $serviceIdsByCode),
            ),
            $serviceIdsByChannel,
        ));
    }

    private function resolveCode(ContainerBuilder $container, string $serviceId): string
    {
        $class = $container->getParameterBag()->resolveValue($container->findDefinition($serviceId)->getClass() ?? $serviceId);
        if (false === is_string($class) || false === is_a(object_or_class: $class, class: ApiAlertRuleInterface::class, allow_string: true)) {
            throw new LogicException(sprintf('API alert rule "%s" must implement "%s".', $serviceId, ApiAlertRuleInterface::class));
        }
        $isWindowRule = is_a(object_or_class: $class, class: ApiAlertWindowRuleInterface::class, allow_string: true);
        $isRevocationRule = is_a(object_or_class: $class, class: ApiAlertRevocationRuleInterface::class, allow_string: true);
        if ($isWindowRule === $isRevocationRule) {
            throw new LogicException(sprintf(
                'API alert rule "%s" must implement exactly one of "%s" and "%s".',
                $serviceId,
                ApiAlertWindowRuleInterface::class,
                ApiAlertRevocationRuleInterface::class,
            ));
        }
        $code = $class::getCode();
        if (mb_strlen($code) > AbstractApiAlert::RULE_MAX_LENGTH) {
            throw new LogicException(sprintf('The code "%s" of API alert rule "%s" is longer than %d characters.', $code, $serviceId, AbstractApiAlert::RULE_MAX_LENGTH));
        }

        return $code;
    }

    /**
     * The interface tags a rule without a channel; each attribute adds a tag with its channel.
     *
     * @param array<array-key, array<string, mixed>> $tags
     *
     * @return list<string> the channel values
     */
    private function resolveChannels(string $serviceId, array $tags): array
    {
        /** @var list<string> $channels */
        $channels = array_column($tags, ApiAlertRuleProvider::RULE_TAG_CHANNEL);
        if (empty($channels)) {
            throw new LogicException(sprintf('API alert rule "%s" needs the attribute "%s".', $serviceId, AsApiAlertRule::class));
        }

        return $channels;
    }
}
