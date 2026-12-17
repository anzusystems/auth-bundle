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
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use Doctrine\DBAL\Connection;
use Symfony\Contracts\Service\ResetInterface;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class TestCallVolumeRule implements ApiAlertWindowRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_CALLS';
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

    public function evaluate(ApiAlertDetectionContext $context, ApiAlertRuleConfig $config): iterable
    {
        if ($this->removedConnection instanceof McpConnection) {
            $this->connection->delete(McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE, ['id' => $this->removedConnection->id]);
            $this->removedConnection = null;
        }
        $minCalls = $config->getParam(TestCallVolumeParam::MinCalls);
        $highFromCalls = $config->getParam(TestCallVolumeParam::HighFromCalls);
        foreach ($context->connections as $activity) {
            foreach ($activity->windowHours as $hour) {
                if ($hour->calls < $minCalls) {
                    continue;
                }

                yield ApiAlertFinding::createForHour(
                    activity: $activity,
                    hour: $hour,
                    comparisons: [ApiAlertComparison::createThreshold(metric: TestApiAlertMetric::CallsPerHour, observed: $hour->calls, threshold: $minCalls)],
                    raisedSeverity: $hour->calls >= $highFromCalls ? ApiAlertSeverity::High : null,
                );
            }
        }
        if ($this->foreignConnection instanceof McpConnection) {
            yield new ApiAlertFinding(connection: $this->foreignConnection, hour: $context->windowFrom, comparisons: []);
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
