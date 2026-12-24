<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class ApiAlertOpenCounts
{
    public function __construct(
        #[Serialize]
        public int $high = 0,
        #[Serialize]
        public int $medium = 0,
        #[Serialize]
        public int $low = 0,
    ) {
    }
}
