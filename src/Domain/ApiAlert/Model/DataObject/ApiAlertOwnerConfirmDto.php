<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class ApiAlertOwnerConfirmDto
{
    #[Serialize]
    public int $lockingVersion = 0;
}
