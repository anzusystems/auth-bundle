<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class ApiAlertRuleCountsDto
{
    public function __construct(
        #[Serialize]
        public int $alerts = 0,
        #[Serialize]
        public int $ok = 0,
        #[Serialize]
        public int $disconnected = 0,
        #[Serialize]
        public int $ownerConfirmed = 0,
        #[Serialize]
        public int $days = AbstractApiAlert::RULE_COUNTS_DAYS,
    ) {
    }
}
