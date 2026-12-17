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
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use Doctrine\DBAL\Connection;
use Symfony\Contracts\Service\ResetInterface;

final class TestCallVolumeRule implements ApiAlertWindowRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_CALLS';
    public const string PARAM_MIN_CALLS = 'minCalls';
    public const string PARAM_HIGH_FROM_CALLS = 'highFromCalls';
    public const int MIN_CALLS = 10;
    public const int HIGH_FROM_CALLS = 50;
    public const string METRIC = 'callsPerHour';
    public const string HISTORY_OPERATION = 'example_read';

    private ?McpConnection $foreignConnection = null;
    private ?McpConnection $removedConnection = null;

    public function __construct(
        private readonly Connection $connection,
    ) {
    }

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
        return ApiAlertSeverity::Medium;
    }

    public function getParamDefinitions(): array
    {
        return [
            new ApiAlertParamDefinition(name: self::PARAM_MIN_CALLS, default: self::MIN_CALLS, min: 1, max: 1_000, unit: ApiAlertParamUnit::Count),
            new ApiAlertParamDefinition(
                name: self::PARAM_HIGH_FROM_CALLS,
                default: self::HIGH_FROM_CALLS,
                min: 2,
                max: 5_000,
                unit: ApiAlertParamUnit::Count,
                greaterThanParam: self::PARAM_MIN_CALLS,
            ),
        ];
    }

    public function getOwnerNotify(): ApiAlertRuleSwitch
    {
        return new ApiAlertRuleSwitch(default: false, editable: true);
    }

    public function getAutoDisconnect(): ApiAlertRuleSwitch
    {
        return new ApiAlertRuleSwitch(default: false, editable: true);
    }

    public function getHistoryOperations(): array
    {
        return [self::HISTORY_OPERATION];
    }

    public function evaluate(ApiAlertDetectionContext $context, ApiAlertRuleConfig $config): iterable
    {
        if ($this->removedConnection instanceof McpConnection) {
            $this->connection->delete(McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE, ['id' => $this->removedConnection->id]);
            $this->removedConnection = null;
        }
        $minCalls = $config->getParam(self::PARAM_MIN_CALLS);
        $highFromCalls = $config->getParam(self::PARAM_HIGH_FROM_CALLS);
        foreach ($context->connections as $activity) {
            foreach ($activity->windowHours as $hour) {
                if ($hour->calls < $minCalls) {
                    continue;
                }

                yield new ApiAlertFinding(
                    connection: $activity->connection,
                    severity: $hour->calls >= $highFromCalls ? ApiAlertSeverity::High : ApiAlertSeverity::Medium,
                    hour: $hour->hour,
                    comparisons: [new ApiAlertComparison(metric: self::METRIC, observed: $hour->calls, baseline: null, threshold: $minCalls)],
                );
            }
        }
        if ($this->foreignConnection instanceof McpConnection) {
            yield new ApiAlertFinding(connection: $this->foreignConnection, severity: ApiAlertSeverity::Medium, hour: $context->windowFrom, comparisons: []);
        }
    }

    public function addForeignFinding(McpConnection $connection): void
    {
        $this->foreignConnection = $connection;
    }

    public function removeConnectionOnEvaluate(McpConnection $connection): void
    {
        $this->removedConnection = $connection;
    }

    public function reset(): void
    {
        $this->foreignConnection = null;
        $this->removedConnection = null;
    }
}
