<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleDefinition;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class TestNewCountryRule implements ApiAlertWindowRuleInterface
{
    public const string CODE = 'TEST_NEW_COUNTRY';

    public static function getCode(): string
    {
        return self::CODE;
    }

    public function getDefinition(): ApiAlertRuleDefinition
    {
        return new ApiAlertRuleDefinition(
            baseSeverity: ApiAlertSeverity::Low,
            ownerNotify: ApiAlertRuleSwitch::Off,
            autoDisconnect: ApiAlertRuleSwitch::Off,
            params: TestNewCountryParam::cases(),
        );
    }

    public function evaluate(ApiAlertDetectionContext $context, ApiAlertRuleConfig $config): iterable
    {
        foreach ($context->connections as $activity) {
            if ($activity->learning) {
                continue;
            }
            foreach ($activity->windowHours as $hour) {
                $newCountries = $activity->findNewCountries($hour);
                if (count($newCountries) < $config->getParam(TestNewCountryParam::MinNewCountries)) {
                    continue;
                }

                yield ApiAlertFinding::createForHour(
                    activity: $activity,
                    hour: $hour,
                    comparisons: [ApiAlertComparison::createNewValues(metric: TestApiAlertMetric::NewCountries, new: $newCountries, known: $activity->knownCountries)],
                );
            }
        }
    }
}
