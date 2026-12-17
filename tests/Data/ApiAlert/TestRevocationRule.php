<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleDefinition;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use RuntimeException;
use Symfony\Contracts\Service\ResetInterface;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class TestRevocationRule implements ApiAlertRevocationRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_REVOCATION';
    public const string FAILURE_MESSAGE = 'Test revocation rule failed.';
    public const string METRIC = 'revokedConnections';

    private bool $failing = false;

    public static function getCode(): string
    {
        return self::CODE;
    }

    public function getDefinition(): ApiAlertRuleDefinition
    {
        return new ApiAlertRuleDefinition(
            baseSeverity: ApiAlertSeverity::High,
            ownerNotify: ApiAlertRuleSwitch::On,
            autoDisconnect: ApiAlertRuleSwitch::Off,
        );
    }

    public function evaluate(McpConnectionRevocation $revocation, ApiAlertRuleConfig $config): ?ApiAlertFinding
    {
        if ($this->failing) {
            $this->failing = false;

            throw new RuntimeException(self::FAILURE_MESSAGE);
        }
        if (false === $revocation->operation->in([ApiLogConnectionOperation::ReuseRevoked, ApiLogConnectionOperation::LeakRevoked])) {
            return null;
        }

        return ApiAlertFinding::createFromRevocation(revocation: $revocation, metric: self::METRIC);
    }

    public function failOnce(): void
    {
        $this->failing = true;
    }

    public function reset(): void
    {
        $this->failing = false;
    }
}
