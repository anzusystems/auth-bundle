<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Resolver;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use LogicException;
use RedisException;

/**
 * A token of the new format is found by its selector and its secret is checked by isSecretMatching(); a legacy token
 * is found by its hash, which already proves the secret.
 */
final readonly class McpTokenCredentialResolver
{
    private const string MESSAGE_OAUTH_DISABLED = 'An OAuth token resolves only with the "mcp_oauth" config section enabled.';

    public function __construct(
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private McpTokenUtil $tokenUtil,
        private ?McpOAuthGrantRepository $grantRepository = null,
        private ?McpOAuthAccessTokenStore $accessTokenStore = null,
    ) {
    }

    public function resolvePersonalAccessToken(McpPlainToken $token): ?AbstractPersonalAccessToken
    {
        if ($token->isLegacy()) {
            return $this->tokenUtil->createLegacyTokenHash($token) |> $this->personalAccessTokenRepository->findOneByTokenHash(...);
        }

        return $this->personalAccessTokenRepository->findOneBySelector((string) $token->selector);
    }

    /**
     * @throws RedisException
     */
    public function resolveGrant(McpPlainToken $token): ?AbstractMcpOAuthGrant
    {
        if (null === $this->grantRepository || null === $this->accessTokenStore) {
            throw new LogicException(self::MESSAGE_OAUTH_DISABLED);
        }
        if (false === $token->isLegacy()) {
            return $this->grantRepository->findOneBySelector((string) $token->selector);
        }
        $tokenHash = $this->tokenUtil->createLegacyTokenHash($token);
        if ($token->kind->is(McpTokenKind::RefreshToken)) {
            return $this->grantRepository->findOneByRefreshTokenHash($tokenHash);
        }
        $grantId = $this->accessTokenStore->findGrantIdByTokenHash($tokenHash);

        return is_int($grantId) ? $this->grantRepository->find($grantId) : null;
    }

    public function isSecretMatching(AbstractPersonalAccessToken|AbstractMcpOAuthGrant $credential, McpPlainToken $token): bool
    {
        if ($token->isLegacy()) {
            return true;
        }
        $expectedHash = match (true) {
            $credential instanceof AbstractPersonalAccessToken => $credential->getTokenHash(),
            $token->kind->is(McpTokenKind::RefreshToken) => $credential->getRefreshTokenHash(),
            default => $credential->getAccessTokenHash(),
        };

        return is_string($expectedHash)
            && $this->tokenUtil->isTokenHashMatching(expectedHash: $expectedHash, token: $token, userId: (int) $credential->getUser()->getId());
    }
}
