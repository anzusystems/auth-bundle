<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Provider;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

/**
 * Reads the settings on every call, so a running command sees a changed setting in its next detection.
 */
final readonly class ApiAlertRuleConfigProvider
{
    public function __construct(
        private ApiAlertRuleProvider $ruleProvider,
        private ApiAlertRuleSettingRepository $settingRepository,
        private ApiAlertRuleConfigFactory $configFactory,
    ) {
    }

    /**
     * @return array<string, ApiAlertRuleConfig> by code
     */
    public function provideConfigs(ApiLogChannel $channel): array
    {
        return $this->configFactory->createAll(
            rules: $this->ruleProvider->provideRules($channel),
            settings: $this->settingRepository->findAllByChannel($channel),
        );
    }

    public function provideConfig(ApiLogChannel $channel, ApiAlertRuleInterface $rule): ApiAlertRuleConfig
    {
        return $this->configFactory->createFromSetting(
            rule: $rule,
            setting: $this->settingRepository->findOneByChannelAndRule($channel, $rule::getCode()),
        );
    }
}
