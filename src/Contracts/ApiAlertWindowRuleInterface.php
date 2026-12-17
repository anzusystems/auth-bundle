<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;

interface ApiAlertWindowRuleInterface extends ApiAlertRuleInterface
{
    /**
     * @return iterable<ApiAlertFinding>
     */
    public function evaluate(ApiAlertDetectionContext $context, ApiAlertRuleConfig $config): iterable;
}
