<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Attributes;

use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use Attribute;

#[Attribute(Attribute::TARGET_CLASS | Attribute::IS_REPEATABLE)]
final readonly class AsApiAlertRule
{
    public function __construct(
        public ApiLogChannel $channel,
    ) {
    }
}
