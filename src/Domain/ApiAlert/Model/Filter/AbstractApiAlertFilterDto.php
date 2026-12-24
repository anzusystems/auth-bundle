<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\CommonBundle\Serializer\Handler\Handlers\QueryEnumArrayHandler;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

abstract class AbstractApiAlertFilterDto
{
    /**
     * @var list<ApiAlertState>
     */
    #[Serialize(handler: QueryEnumArrayHandler::class, type: ApiAlertState::class)]
    public array $states = [];
}
