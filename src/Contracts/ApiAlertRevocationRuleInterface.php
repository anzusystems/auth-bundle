<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;

interface ApiAlertRevocationRuleInterface extends ApiAlertRuleInterface
{
    public function evaluate(McpConnectionRevocation $revocation, ApiAlertRuleConfig $config): ?ApiAlertFinding;
}
