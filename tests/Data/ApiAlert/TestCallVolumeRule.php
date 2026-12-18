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
use AnzuSystems\Contracts\AnzuApp;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use Symfony\Contracts\Service\ResetInterface;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class TestCallVolumeRule implements ApiAlertWindowRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_CALLS';
    public const string HISTORY_OPERATION = 'example_read';

    private ?McpConnection $foreignConnection = null;
    private ?McpConnection $removedConnection = null;
    private ?McpConnection $revokedConnection = null;
    private ?McpConnection $hourlessConnection = null;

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
        if ($this->revokedConnection instanceof McpConnection) {
            $this->connection->update(
                table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
                data: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => AnzuApp::date()],
                criteria: ['id' => $this->revokedConnection->id],
                types: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => Types::DATETIME_IMMUTABLE],
            );
            $this->revokedConnection = null;
        }
        if ($this->hourlessConnection instanceof McpConnection) {
            yield new ApiAlertFinding(connection: $this->hourlessConnection, windowHour: null, comparisons: []);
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
            yield new ApiAlertFinding(connection: $this->foreignConnection, windowHour: null, comparisons: []);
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

    public function revokeConnectionOnEvaluate(McpConnection $connection): void
    {
        $this->revokedConnection = $connection;
    }

    public function addFindingWithoutHour(McpConnection $connection): void
    {
        $this->hourlessConnection = $connection;
    }

    public function reset(): void
    {
        $this->foreignConnection = null;
        $this->removedConnection = null;
        $this->revokedConnection = null;
        $this->hourlessConnection = null;
    }
}
