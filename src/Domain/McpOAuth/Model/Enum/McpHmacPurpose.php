<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum McpHmacPurpose: string implements EnumInterface
{
    use BaseEnumTrait;

    case AuthorizationCode = 'authorizationCode';
    case BrowserBinding = 'browserBinding';
    case Approval = 'approval';
    case AuthorizationCodeRecord = 'authorizationCodeRecord';
    case AuthorizationRequestRecord = 'authorizationRequestRecord';
    case ClientMetadataRecord = 'clientMetadataRecord';

    public const Default = self::AuthorizationCode;
}
