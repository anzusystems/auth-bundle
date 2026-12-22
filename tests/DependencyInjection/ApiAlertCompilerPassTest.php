<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\DependencyInjection;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\DependencyInjection\Compiler\ApiAlertCompilerPass;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleDefinition;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Finder\ApiUsageHourlyFinder;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\Argument\ServiceLocatorArgument;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

final class ApiAlertCompilerPassTest extends TestCase
{
    private const string MCP = ApiLogChannel::Mcp->value;
    private const string OTHER_CHANNEL = 'otherChannel';

    /**
     * @param list<array{class: class-string, channels: list<string>}> $rules
     */
    #[DataProvider('invalidRuleDataProvider')]
    public function testInvalidRuleStopsTheBuild(array $rules, string $expectedMessage): void
    {
        $container = $this->createContainer(isUsageSummaryEnabled: true, rules: $rules);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage($expectedMessage);

        new ApiAlertCompilerPass()->process($container);
    }

    /**
     * @return iterable<string, array{rules: list<array{class: class-string, channels: list<string>}>, expectedMessage: string}>
     */
    public static function invalidRuleDataProvider(): iterable
    {
        yield 'only the rule interface' => [
            'rules' => [['class' => self::createRuleWithoutType()::class, 'channels' => [self::MCP]]],
            'expectedMessage' => 'must implement exactly one of',
        ];
        yield 'both rule types' => [
            'rules' => [['class' => self::createRuleOfBothTypes()::class, 'channels' => [self::MCP]]],
            'expectedMessage' => 'must implement exactly one of',
        ];
        yield 'a rule without the attribute' => [
            'rules' => [['class' => TestCallVolumeRule::class, 'channels' => []]],
            'expectedMessage' => 'needs the attribute',
        ];
        yield 'two rules with the same code in one channel' => [
            'rules' => [
                ['class' => TestCallVolumeRule::class, 'channels' => [self::MCP]],
                ['class' => TestCallVolumeRule::class, 'channels' => [self::MCP]],
            ],
            'expectedMessage' => sprintf('have the same code "%s" in the channel "%s"', TestCallVolumeRule::CODE, self::MCP),
        ];
        yield 'a code over the length limit' => [
            'rules' => [['class' => self::createRuleWithALongCode()::class, 'channels' => [self::MCP]]],
            'expectedMessage' => sprintf('is longer than %d characters', AbstractApiAlert::RULE_MAX_LENGTH),
        ];
    }

    public function testMissingUsageSummaryStopsTheBuild(): void
    {
        $container = $this->createContainer(
            isUsageSummaryEnabled: false,
            rules: [['class' => TestCallVolumeRule::class, 'channels' => [self::MCP]]],
        );

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('anzu_systems_common.api_log.usage_hourly_entity_class');

        new ApiAlertCompilerPass()->process($container);
    }

    public function testDisabledAlertsDoNotStopTheBuild(): void
    {
        $container = new ContainerBuilder();
        $container->register('rule', TestCallVolumeRule::class)->addTag(ApiAlertRuleProvider::RULE_TAG);

        new ApiAlertCompilerPass()->process($container);

        self::assertFalse($container->has(ApiAlertRuleProvider::class));
    }

    public function testValidRulesPass(): void
    {
        $container = $this->createContainer(
            isUsageSummaryEnabled: true,
            rules: [
                ['class' => TestCallVolumeRule::class, 'channels' => [self::MCP]],
                ['class' => TestNewCountryRule::class, 'channels' => [self::MCP]],
                ['class' => TestRevocationRule::class, 'channels' => [self::MCP]],
            ],
        );

        new ApiAlertCompilerPass()->process($container);

        self::assertSame(
            [
                self::MCP => [
                    TestCallVolumeRule::CODE => 'rule.0',
                    TestNewCountryRule::CODE => 'rule.1',
                    TestRevocationRule::CODE => 'rule.2',
                ],
            ],
            $this->getServiceIdsByChannel($container),
        );
    }

    public function testOneRuleInTwoChannels(): void
    {
        $container = $this->createContainer(
            isUsageSummaryEnabled: true,
            rules: [
                ['class' => TestCallVolumeRule::class, 'channels' => [self::MCP, self::OTHER_CHANNEL]],
                ['class' => TestRevocationRule::class, 'channels' => [self::OTHER_CHANNEL]],
            ],
        );

        new ApiAlertCompilerPass()->process($container);

        self::assertSame(
            [
                self::MCP => [TestCallVolumeRule::CODE => 'rule.0'],
                self::OTHER_CHANNEL => [TestCallVolumeRule::CODE => 'rule.0', TestRevocationRule::CODE => 'rule.1'],
            ],
            $this->getServiceIdsByChannel($container),
        );
    }

    /**
     * @return array<string, array<string, string>>
     */
    private function getServiceIdsByChannel(ContainerBuilder $container): array
    {
        $locators = $container->getDefinition(ApiAlertRuleProvider::class)->getArgument('$rules');
        self::assertIsArray($locators);
        $serviceIdsByChannel = [];
        foreach ($locators as $channel => $locator) {
            self::assertInstanceOf(ServiceLocatorArgument::class, $locator);
            $serviceIdsByChannel[$channel] = array_map(static fn (Reference $reference): string => (string) $reference, $locator->getValues());
        }

        return $serviceIdsByChannel;
    }

    /**
     * The interface tag comes from the autoconfiguration of the rule interface, the channel tags from the attributes.
     *
     * @param list<array{class: class-string, channels: list<string>}> $rules
     */
    private function createContainer(bool $isUsageSummaryEnabled, array $rules): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register(ApiAlertRuleProvider::class);
        if ($isUsageSummaryEnabled) {
            $container->register(ApiUsageHourlyFinder::class);
        }
        foreach ($rules as $index => $rule) {
            $definition = $container->register('rule.' . $index, $rule['class'])
                ->addTag(ApiAlertRuleProvider::RULE_TAG)
            ;
            foreach ($rule['channels'] as $channel) {
                $definition->addTag(ApiAlertRuleProvider::RULE_TAG, [ApiAlertRuleProvider::RULE_TAG_CHANNEL => $channel]);
            }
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

            public function getDefinition(): ApiAlertRuleDefinition
            {
                return new ApiAlertRuleDefinition(
                    baseSeverity: ApiAlertSeverity::Low,
                    ownerNotify: ApiAlertRuleSwitch::Off,
                    autoDisconnect: ApiAlertRuleSwitch::Off,
                );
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

            public function getDefinition(): ApiAlertRuleDefinition
            {
                return new ApiAlertRuleDefinition(
                    baseSeverity: ApiAlertSeverity::Low,
                    ownerNotify: ApiAlertRuleSwitch::Off,
                    autoDisconnect: ApiAlertRuleSwitch::Off,
                );
            }

            public function evaluate(
                ApiAlertConnectionActivity $activity,
                ApiAlertDetectionContext $context,
                ApiAlertRuleConfig $config,
            ): never {
                throw new LogicException('Never evaluated.');
            }

            public function getOperation(): ApiLogConnectionOperation
            {
                return ApiLogConnectionOperation::ReuseRevoked;
            }
        };
    }

    private static function createRuleWithALongCode(): ApiAlertRuleInterface
    {
        return new class() implements ApiAlertRevocationRuleInterface {
            public static function getCode(): string
            {
                return str_repeat('A', AbstractApiAlert::RULE_MAX_LENGTH + 1);
            }

            public function getDefinition(): ApiAlertRuleDefinition
            {
                return new ApiAlertRuleDefinition(
                    baseSeverity: ApiAlertSeverity::Low,
                    ownerNotify: ApiAlertRuleSwitch::Off,
                    autoDisconnect: ApiAlertRuleSwitch::Off,
                );
            }

            public function getOperation(): ApiLogConnectionOperation
            {
                return ApiLogConnectionOperation::ReuseRevoked;
            }
        };
    }
}
