<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class McpOAuthTokenResponseDto
{
    public const string TOKEN_TYPE = 'Bearer';

    public function __construct(
        #[Serialize(serializedName: 'access_token')]
        public string $accessToken,
        #[Serialize(serializedName: 'expires_in')]
        public int $expiresIn,
        #[Serialize(serializedName: 'refresh_token')]
        public string $refreshToken,
        #[Serialize(serializedName: 'token_type')]
        public string $tokenType = self::TOKEN_TYPE,
        #[Serialize]
        public string $scope = AbstractMcpOAuthGrant::SCOPE,
    ) {
    }
}
