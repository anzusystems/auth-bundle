<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleDefinition;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use Closure;
use Symfony\Contracts\Service\ResetInterface;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class TestCallVolumeRule implements ApiAlertWindowRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_CALLS';
    public const string HISTORY_OPERATION = 'example_read';

    private ?Closure $evaluateAction = null;
    private bool $hourlessFindingAdded = false;
    private bool $countriesObserved = false;
    private bool $invalidSecretIpsObserved = false;

    public static function getCode(): string
    {
        return self::CODE;
    }

    public function getDefinition(): ApiAlertRuleDefinition
    {
        return new ApiAlertRuleDefinition(
            baseSeverity: ApiAlertSeverity::Medium,
            ownerNotify: ApiAlertRuleSwitch::Optional,
            autoDisconnect: ApiAlertRuleSwitch::Optional,
            params: TestCallVolumeParam::cases(),
            historyOperations: [self::HISTORY_OPERATION],
        );
    }

    public function evaluate(
        ApiAlertConnectionActivity $activity,
        ApiAlertDetectionContext $context,
        ApiAlertRuleConfig $config,
    ): iterable {
        if ($this->evaluateAction instanceof Closure) {
            $action = $this->evaluateAction;
            $this->evaluateAction = null;
            $action();
        }
        if ($this->hourlessFindingAdded) {
            yield new ApiAlertFinding(windowHour: null, comparisons: []);
        }
        $minCalls = $config->getParam(TestCallVolumeParam::MinCalls);
        $highFromCalls = $config->getParam(TestCallVolumeParam::HighFromCalls);
        foreach ($activity->windowHours as $hour) {
            if ($hour->calls < $minCalls) {
                continue;
            }

            yield ApiAlertFinding::createForHour(
                hour: $hour,
                comparisons: [
                    ApiAlertComparison::createThreshold(metric: TestApiAlertMetric::CallsPerHour, observed: $hour->calls, threshold: $minCalls),
                    ...($this->countriesObserved
                        ? [ApiAlertComparison::createNewValues(metric: TestApiAlertMetric::NewCountries, new: $hour->countries, known: [])]
                        : []),
                    ...($this->invalidSecretIpsObserved
                        ? [ApiAlertComparison::createObserved(metric: TestApiAlertMetric::InvalidSecretIps, observed: $hour->invalidSecretIps)]
                        : []),
                ],
                raisedSeverity: $hour->calls >= $highFromCalls ? ApiAlertSeverity::High : null,
            );
        }
    }

    /**
     * @param Closure(): mixed $action runs once, after the engine loaded the open alerts of the batch
     */
    public function runOnEvaluate(Closure $action): void
    {
        $this->evaluateAction = $action;
    }

    public function addFindingWithoutHour(): void
    {
        $this->hourlessFindingAdded = true;
    }

    public function observeCountries(): void
    {
        $this->countriesObserved = true;
    }

    public function observeInvalidSecretIps(): void
    {
        $this->invalidSecretIpsObserved = true;
    }

    public function reset(): void
    {
        $this->evaluateAction = null;
        $this->hourlessFindingAdded = false;
        $this->countriesObserved = false;
        $this->invalidSecretIpsObserved = false;
    }
}
