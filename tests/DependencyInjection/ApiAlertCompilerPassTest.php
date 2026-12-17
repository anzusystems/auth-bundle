<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\DependencyInjection;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\DependencyInjection\Compiler\ApiAlertCompilerPass;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Finder\ApiUsageHourlyFinder;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\Argument\ServiceLocatorArgument;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

final class ApiAlertCompilerPassTest extends TestCase
{
    /**
     * @param list<class-string> $ruleClasses
     */
    #[DataProvider('invalidRuleDataProvider')]
    public function testInvalidRuleStopsTheBuild(array $ruleClasses): void
    {
        $container = $this->createContainer(isUsageSummaryEnabled: true, ruleClasses: $ruleClasses);

        $this->expectException(LogicException::class);

        new ApiAlertCompilerPass()->process($container);
    }

    /**
     * @return iterable<string, array{ruleClasses: list<class-string>}>
     */
    public static function invalidRuleDataProvider(): iterable
    {
        yield 'only the rule interface' => [
            'ruleClasses' => [self::createRuleWithoutType()::class],
        ];
        yield 'both rule types' => ['ruleClasses' => [self::createRuleOfBothTypes()::class]];
        yield 'two rules with the same code' => ['ruleClasses' => [TestCallVolumeRule::class, TestCallVolumeRule::class]];
        yield 'a code longer than 32 characters' => ['ruleClasses' => [self::createRuleWithALongCode()::class]];
    }

    public function testMissingUsageSummaryStopsTheBuild(): void
    {
        $container = $this->createContainer(isUsageSummaryEnabled: false, ruleClasses: [TestCallVolumeRule::class]);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('anzu_systems_common.api_log.usage_hourly_entity_class');

        new ApiAlertCompilerPass()->process($container);
    }

    public function testValidRulesPass(): void
    {
        $container = $this->createContainer(
            isUsageSummaryEnabled: true,
            ruleClasses: [TestCallVolumeRule::class, TestNewCountryRule::class, TestRevocationRule::class],
        );

        new ApiAlertCompilerPass()->process($container);

        $rules = $container->getDefinition(ApiAlertRuleProvider::class)->getArgument('$rules');
        self::assertInstanceOf(ServiceLocatorArgument::class, $rules);
        self::assertSame(
            [
                TestCallVolumeRule::CODE => 'rule.0',
                TestNewCountryRule::CODE => 'rule.1',
                TestRevocationRule::CODE => 'rule.2',
            ],
            array_map(static fn (Reference $reference): string => (string) $reference, $rules->getValues()),
        );
    }

    /**
     * @param list<class-string> $ruleClasses
     */
    private function createContainer(bool $isUsageSummaryEnabled, array $ruleClasses): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register(ApiAlertRuleProvider::class);
        if ($isUsageSummaryEnabled) {
            $container->register(ApiUsageHourlyFinder::class);
        }
        foreach ($ruleClasses as $index => $ruleClass) {
            $container->register('rule.' . $index, $ruleClass)
                ->addTag(ApiAlertRuleProvider::RULE_TAG)
            ;
        }

        return $container;
    }

    private static function createRuleWithoutType(): ApiAlertRuleInterface
    {
        return new class() implements ApiAlertRuleInterface {
            public static function getCode(): string
            {
                return 'TEST_WITHOUT_TYPE';
            }

            public function getChannel(): ApiLogChannel
            {
                return ApiLogChannel::Mcp;
            }

            public function getBaseSeverity(): ApiAlertSeverity
            {
                return ApiAlertSeverity::Low;
            }

            public function getParamDefinitions(): array
            {
                return [];
            }

            public function getOwnerNotify(): ApiAlertRuleSwitch
            {
                return new ApiAlertRuleSwitch(default: false, editable: false);
            }

            public function getAutoDisconnect(): ApiAlertRuleSwitch
            {
                return new ApiAlertRuleSwitch(default: false, editable: false);
            }
        };
    }

    private static function createRuleOfBothTypes(): ApiAlertRuleInterface
    {
        return new class() implements ApiAlertWindowRuleInterface, ApiAlertRevocationRuleInterface {
            public static function getCode(): string
            {
                return 'TEST_BOTH_TYPES';
            }

            public function getChannel(): ApiLogChannel
            {
                return ApiLogChannel::Mcp;
            }

            public function getBaseSeverity(): ApiAlertSeverity
            {
                return ApiAlertSeverity::Low;
            }

            public function getParamDefinitions(): array
            {
                return [];
            }

            public function getOwnerNotify(): ApiAlertRuleSwitch
            {
                return new ApiAlertRuleSwitch(default: false, editable: false);
            }

            public function getAutoDisconnect(): ApiAlertRuleSwitch
            {
                return new ApiAlertRuleSwitch(default: false, editable: false);
            }

            public function getHistoryOperations(): array
            {
                return [];
            }

            public function evaluate(ApiAlertDetectionContext|McpConnectionRevocation $context, ApiAlertRuleConfig $config): never
            {
                throw new LogicException('Never evaluated.');
            }
        };
    }

    private static function createRuleWithALongCode(): ApiAlertRuleInterface
    {
        return new class() implements ApiAlertRevocationRuleInterface {
            public static function getCode(): string
            {
                return 'TEST_CODE_LONGER_THAN_THE_COLUMN_';
            }

            public function getChannel(): ApiLogChannel
            {
                return ApiLogChannel::Mcp;
            }

            public function getBaseSeverity(): ApiAlertSeverity
            {
                return ApiAlertSeverity::Low;
            }

            public function getParamDefinitions(): array
            {
                return [];
            }

            public function getOwnerNotify(): ApiAlertRuleSwitch
            {
                return new ApiAlertRuleSwitch(default: false, editable: false);
            }

            public function getAutoDisconnect(): ApiAlertRuleSwitch
            {
                return new ApiAlertRuleSwitch(default: false, editable: false);
            }

            public function evaluate(McpConnectionRevocation $revocation, ApiAlertRuleConfig $config): ?ApiAlertFinding
            {
                return null;
            }
        };
    }
}
