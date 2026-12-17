<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use RuntimeException;
use Symfony\Contracts\Service\ResetInterface;

final class TestRevocationRule implements ApiAlertRevocationRuleInterface, ResetInterface
{
    public const string CODE = 'TEST_REVOCATION';
    public const string FAILURE_MESSAGE = 'Test revocation rule failed.';

    private bool $failing = false;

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
        return ApiAlertSeverity::High;
    }

    public function getParamDefinitions(): array
    {
        return [];
    }

    public function getOwnerNotify(): ApiAlertRuleSwitch
    {
        return new ApiAlertRuleSwitch(default: true, editable: false);
    }

    public function getAutoDisconnect(): ApiAlertRuleSwitch
    {
        return new ApiAlertRuleSwitch(default: false, editable: false);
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

        return new ApiAlertFinding(connection: $revocation->connection, severity: ApiAlertSeverity::High, hour: null, comparisons: []);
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
