<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertParamUnit;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleSwitch;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

final class TestNewCountryRule implements ApiAlertWindowRuleInterface
{
    public const string CODE = 'TEST_NEW_COUNTRY';
    public const string PARAM_MIN_NEW_COUNTRIES = 'minNewCountries';
    public const string METRIC = 'newCountries';

    public static function getCode(): string
    {
        return self::CODE;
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
        return [new ApiAlertParamDefinition(name: self::PARAM_MIN_NEW_COUNTRIES, default: 1, min: 1, max: 5, unit: ApiAlertParamUnit::Count)];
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

    public function evaluate(ApiAlertDetectionContext $context, ApiAlertRuleConfig $config): iterable
    {
        foreach ($context->connections as $activity) {
            if ($activity->learning) {
                continue;
            }
            foreach ($activity->windowHours as $hour) {
                $newCountries = array_values(array_filter(
                    $hour->countries,
                    static fn (?string $country): bool => false === in_array(needle: $country, haystack: $activity->knownCountries, strict: true),
                ));
                if (count($newCountries) < $config->getParam(self::PARAM_MIN_NEW_COUNTRIES)) {
                    continue;
                }

                yield new ApiAlertFinding(
                    connection: $activity->connection,
                    severity: ApiAlertSeverity::Low,
                    hour: $hour->hour,
                    comparisons: [new ApiAlertComparison(metric: self::METRIC, observed: $newCountries, baseline: $activity->knownCountries, threshold: null)],
                );
            }
        }
    }
}
