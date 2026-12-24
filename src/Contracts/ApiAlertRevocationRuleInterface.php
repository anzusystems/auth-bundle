<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;

interface ApiAlertRevocationRuleInterface extends ApiAlertRuleInterface
{
    public function getOperation(): ApiLogConnectionOperation;
}
