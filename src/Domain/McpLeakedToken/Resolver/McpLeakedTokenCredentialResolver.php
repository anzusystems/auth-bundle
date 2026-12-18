<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpConnection\Resolver\McpTokenCredentialResolver;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\Contracts\AnzuApp;
use RedisException;

/**
 * The state of the user is not checked: a disabled user would get the leaked token back when enabled again.
 */
final readonly class McpLeakedTokenCredentialResolver
{
    public function __construct(
        private McpTokenCredentialResolver $credentialResolver,
        private McpTokenConfiguration $tokenConfiguration,
    ) {
    }

    public function resolvePersonalAccessToken(McpPlainToken $token): ?AbstractPersonalAccessToken
    {
        $personalAccessToken = $this->credentialResolver->resolvePersonalAccessToken($token);
        if (null === $personalAccessToken
            || $personalAccessToken->isRevoked()
            || $personalAccessToken->isExpired()
            || false === $this->credentialResolver->isSecretMatching(credential: $personalAccessToken, token: $token)
        ) {
            return null;
        }

        return $personalAccessToken;
    }

    /**
     * The last access token stays valid after its expiry while the grant lives: its leak means a leak of the storage
     * of the client, which holds the refresh token too.
     *
     * @throws RedisException
     */
    public function resolveGrant(McpPlainToken $token): ?AbstractMcpOAuthGrant
    {
        if ($this->tokenConfiguration->isRefusedLegacyAccessToken($token)) {
            return null;
        }
        $grant = $this->credentialResolver->resolveGrant($token);
        if (null === $grant
            || false === $this->credentialResolver->isSecretMatching(credential: $grant, token: $token)
            || false === $grant->isActive(AnzuApp::date())
        ) {
            return null;
        }

        return $grant;
    }
}
