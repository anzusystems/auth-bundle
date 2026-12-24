<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleDefinition;

interface ApiAlertRuleInterface
{
    public static function getCode(): string;

    public function getDefinition(): ApiAlertRuleDefinition;
}
