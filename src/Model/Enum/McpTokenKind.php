<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Model\Enum;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum McpTokenKind: string implements EnumInterface
{
    use BaseEnumTrait;

    case PersonalAccessToken = 'personalAccessToken';
    case AccessToken = 'accessToken';
    case RefreshToken = 'refreshToken';

    public const Default = self::PersonalAccessToken;

    public static function createFromToken(string $token): ?self
    {
        return array_find(self::cases(), static fn (self $kind): bool => str_starts_with($token, $kind->getPrefix()));
    }

    public function getPrefix(): string
    {
        return match ($this) {
            self::PersonalAccessToken => AbstractPersonalAccessToken::TOKEN_PREFIX,
            self::AccessToken => AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX,
            self::RefreshToken => AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX,
        };
    }
}
