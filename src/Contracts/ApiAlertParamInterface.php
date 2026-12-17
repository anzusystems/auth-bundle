<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Contracts;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use BackedEnum;

/**
 * @property string $value the name of the parameter, stored in the rule setting and the alert evidence
 */
interface ApiAlertParamInterface extends BackedEnum
{
    public function getDefinition(): ApiAlertParamDefinition;
}
