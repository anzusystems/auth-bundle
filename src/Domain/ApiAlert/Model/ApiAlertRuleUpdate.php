<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleUpdateDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints\ApiAlertRuleUpdateValid;

#[ApiAlertRuleUpdateValid]
final readonly class ApiAlertRuleUpdate
{
    public function __construct(
        public ApiAlertRuleInterface $rule,
        public ApiAlertRuleUpdateDto $update,
    ) {
    }
}
