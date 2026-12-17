<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use DateTimeImmutable;
use RedisException;

/**
 * The state of the user is not checked: a disabled user would get the leaked token back when enabled again.
 */
final readonly class McpLeakedTokenCredentialResolver
{
    public function __construct(
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private McpOAuthGrantRepository $grantRepository,
        private McpOAuthAccessTokenStore $accessTokenStore,
        private McpTokenUtil $tokenUtil,
        private McpTokenConfiguration $tokenConfiguration,
    ) {
    }

    public function resolvePersonalAccessToken(McpPlainToken $token, DateTimeImmutable $now): ?AbstractPersonalAccessToken
    {
        $personalAccessToken = $this->findPersonalAccessToken($token);
        if (null === $personalAccessToken || $personalAccessToken->isRevoked()) {
            return null;
        }
        $expiresAt = $personalAccessToken->getExpiresAt();
        if ($expiresAt instanceof DateTimeImmutable && $expiresAt <= $now) {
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
    public function resolveGrant(McpPlainToken $token, DateTimeImmutable $now): ?AbstractMcpOAuthGrant
    {
        $grant = $token->isLegacy() ? $this->findGrantByLegacyToken($token) : $this->findGrantByToken($token);
        if (null === $grant || false === $grant->isActive($now)) {
            return null;
        }

        return $grant;
    }

    private function findPersonalAccessToken(McpPlainToken $token): ?AbstractPersonalAccessToken
    {
        if ($token->isLegacy()) {
            return $this->tokenUtil->createLegacyTokenHash($token) |> $this->personalAccessTokenRepository->findOneByTokenHash(...);
        }
        $personalAccessToken = $this->personalAccessTokenRepository->findOneBySelector((string) $token->selector);
        if (null === $personalAccessToken
            || false === $this->tokenUtil->isTokenHashMatching(
                expectedHash: $personalAccessToken->getTokenHash(),
                token: $token,
                userId: (int) $personalAccessToken->getUser()->getId(),
            )
        ) {
            return null;
        }

        return $personalAccessToken;
    }

    private function findGrantByToken(McpPlainToken $token): ?AbstractMcpOAuthGrant
    {
        $grant = $this->grantRepository->findOneBySelector((string) $token->selector);
        if (null === $grant) {
            return null;
        }
        $expectedHash = $token->kind->is(McpTokenKind::RefreshToken) ? $grant->getRefreshTokenHash() : $grant->getAccessTokenHash();
        if (null === $expectedHash
            || false === $this->tokenUtil->isTokenHashMatching(expectedHash: $expectedHash, token: $token, userId: (int) $grant->getUser()->getId())
        ) {
            return null;
        }

        return $grant;
    }

    /**
     * An old access token is valid only with the old token format; with the new one the authenticator refuses it.
     *
     * @throws RedisException
     */
    private function findGrantByLegacyToken(McpPlainToken $token): ?AbstractMcpOAuthGrant
    {
        $tokenHash = $this->tokenUtil->createLegacyTokenHash($token);
        if ($token->kind->is(McpTokenKind::RefreshToken)) {
            return $this->grantRepository->findOneByRefreshTokenHash($tokenHash);
        }
        if ($this->tokenConfiguration->tokenFormat->is(McpTokenFormat::New)) {
            return null;
        }
        $grantId = $this->accessTokenStore->findGrantIdByTokenHash($tokenHash);

        return is_int($grantId) ? $this->grantRepository->find($grantId) : null;
    }
}
