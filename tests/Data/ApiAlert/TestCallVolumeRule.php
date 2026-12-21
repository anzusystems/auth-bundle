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
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
use Closure;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use Symfony\Contracts\Service\ResetInterface;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class TestCallVolumeRule implements ApiAlertWindowRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_CALLS';
    public const string HISTORY_OPERATION = 'example_read';

    private ?McpConnection $removedConnection = null;
    private ?McpConnection $revokedConnection = null;
    private ?Closure $evaluateAction = null;
    private bool $hourlessFindingAdded = false;
    private bool $countriesObserved = false;
    private bool $failureIpsObserved = false;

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

    public function evaluate(
        ApiAlertConnectionActivity $activity,
        ApiAlertDetectionContext $context,
        ApiAlertRuleConfig $config,
    ): iterable {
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
                    ...($this->failureIpsObserved
                        ? [ApiAlertComparison::createObserved(metric: TestApiAlertMetric::FailureIps, observed: $hour->failureIps)]
                        : []),
                ],
                raisedSeverity: $hour->calls >= $highFromCalls ? ApiAlertSeverity::High : null,
            );
        }
    }

    public function removeConnectionOnEvaluate(McpConnection $connection): void
    {
        $this->removedConnection = $connection;
    }

    public function revokeConnectionOnEvaluate(McpConnection $connection): void
    {
        $this->revokedConnection = $connection;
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

    public function observeFailureIps(): void
    {
        $this->failureIpsObserved = true;
    }

    public function reset(): void
    {
        $this->removedConnection = null;
        $this->revokedConnection = null;
        $this->evaluateAction = null;
        $this->hourlessFindingAdded = false;
        $this->countriesObserved = false;
        $this->failureIpsObserved = false;
    }
}
