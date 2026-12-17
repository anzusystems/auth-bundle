<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;

final readonly class ApiAlertDetectedFinding
{
    /**
     * @param list<string> $relatedRules
     */
    public function __construct(
        public ApiAlertWindowRuleInterface $rule,
        public ApiAlertRuleConfig $config,
        public ApiAlertConnection $connection,
        public ApiAlertFinding $finding,
        public array $relatedRules,
    ) {
    }
}
