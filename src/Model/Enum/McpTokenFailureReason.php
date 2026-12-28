<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum McpTokenFailureReason: string implements EnumInterface
{
    use BaseEnumTrait;

    case MalformedToken = 'malformedToken';
    case UnknownToken = 'unknownToken';
    case InvalidSecret = 'invalidSecret';
    case LegacyTokenRejected = 'legacyTokenRejected';
    case ChannelMismatch = 'channelMismatch';
    case Revoked = 'revoked';
    case Expired = 'expired';
    case UserDisabled = 'userDisabled';
    case IpNotAllowed = 'ipNotAllowed';
    case ClientMismatch = 'clientMismatch';
    case ResourceMismatch = 'resourceMismatch';
    case MissingToken = 'missingToken';

    public const Default = self::UnknownToken;
}
