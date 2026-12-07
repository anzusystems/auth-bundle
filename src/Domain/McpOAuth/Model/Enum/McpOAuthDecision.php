<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum McpOAuthDecision: string implements EnumInterface
{
    use BaseEnumTrait;

    case Pending = 'pending';
    case Approved = 'approved';
    case Denied = 'denied';

    public const Default = self::Pending;
}
