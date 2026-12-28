<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\ApiAlert;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleDefinition;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
#[AsApiAlertRule(channel: ApiLogChannel::Ext)]
final class TestLeakRevocationRule implements ApiAlertRevocationRuleInterface
{
    public const string CODE = 'TEST_LEAK_REVOCATION';

    public static function getCode(): string
    {
        return self::CODE;
    }

    public function getDefinition(): ApiAlertRuleDefinition
    {
        return new ApiAlertRuleDefinition(
            baseSeverity: ApiAlertSeverity::High,
            ownerNotify: ApiAlertRuleSwitch::OptionalOn,
            autoDisconnect: ApiAlertRuleSwitch::Off,
        );
    }

    public function getOperation(): ApiLogConnectionOperation
    {
        return ApiLogConnectionOperation::LeakRevoked;
    }
}
