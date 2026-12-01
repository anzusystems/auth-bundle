<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthTokenException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthGrantFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthTokenResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthUsedRefreshTokenStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\OptimisticLockException;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Psr\Log\LoggerInterface;
use Random\RandomException;
use RedisException;

final readonly class McpOAuthTokenFacade
{
    public const int REFRESH_TOKEN_REUSE_GRACE_SECONDS = 60;
    public const string LOG_MESSAGE_GRANT_CREATED = 'MCP OAuth connection created.';
    public const string LOG_MESSAGE_GRANT_REVOKED_ON_REUSE = 'MCP OAuth connection revoked: a rotated refresh token was used again after the grace period.';
    public const string LOG_MESSAGE_REFRESH_RACE_LOST = 'MCP OAuth refresh refused: another refresh of the connection rotated the token at the same time.';
    public const string LOG_MESSAGE_REUSED_IN_GRACE = 'MCP OAuth refresh refused: a rotated refresh token was used again within the grace period.';

    private const string CODE_VERIFIER_PATTERN = '~^[A-Za-z0-9\-._\~]{43,128}$~';

    /**
     * @param class-string<AnzuUser> $userEntityClass
     */
    public function __construct(
        private McpOAuthConfiguration $configuration,
        private McpOAuthServerMetadataProvider $metadataProvider,
        private McpOAuthSecretFactory $secretFactory,
        private McpOAuthGrantFactory $grantFactory,
        private McpOAuthGrantManager $grantManager,
        private McpOAuthGrantRepository $grantRepository,
        private McpOAuthGrantFacade $grantFacade,
        private McpOAuthCodeStore $codeStore,
        private McpOAuthAccessTokenStore $accessTokenStore,
        private McpOAuthUsedRefreshTokenStore $usedRefreshTokenStore,
        private McpOAuthGrantNotifierInterface $grantNotifier,
        private CurrentAnzuUserProvider $currentUserProvider,
        private EntityManagerInterface $entityManager,
        private LoggerInterface $logger,
        private string $userEntityClass,
    ) {
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RandomException
     * @throws SerializerException
     */
    public function issue(McpOAuthParameters $parameters): McpOAuthTokenResponseDto
    {
        if (AnzuApp::isReadOnlyMode()) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE);
        }
        $clientId = $parameters->findOne(McpOAuthParameters::CLIENT_ID);
        $grantType = $parameters->findOne(McpOAuthParameters::GRANT_TYPE);
        if ($parameters->hasDuplicates() || null === $clientId || StringHelper::isEmpty($clientId) || null === $grantType) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_REQUEST);
        }
        $resource = $parameters->findOne(McpOAuthParameters::RESOURCE);
        if (is_string($resource) && false === $this->metadataProvider->isResource($resource)) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_TARGET);
        }

        try {
            return match ($grantType) {
                McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE => $this->exchangeCode($parameters, $clientId),
                McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_REFRESH_TOKEN => $this->refresh($parameters, $clientId),
                default => throw new McpOAuthTokenException(McpOAuthException::ERROR_UNSUPPORTED_GRANT_TYPE),
            };
        } catch (RedisException $exception) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE, $exception);
        }
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    private function exchangeCode(McpOAuthParameters $parameters, string $clientId): McpOAuthTokenResponseDto
    {
        $plainCode = $parameters->findOne(McpOAuthParameters::CODE);
        $redirectUri = $parameters->findOne(McpOAuthParameters::REDIRECT_URI);
        $codeVerifier = (string) $parameters->findOne(McpOAuthParameters::CODE_VERIFIER);
        if (null === $plainCode || null === $redirectUri || 1 !== preg_match(self::CODE_VERIFIER_PATTERN, $codeVerifier)) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_REQUEST);
        }
        $code = $this->codeStore->consumeOneByCodeHash(AbstractMcpOAuthGrant::hashToken($plainCode));
        if (null === $code
            || StringHelper::isNotSame($code->clientId, $clientId)
            || StringHelper::isNotSame($code->redirectUri, $redirectUri)
            || false === $this->isCodeVerifierMatching($code, $codeVerifier)
        ) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
        }
        $user = $this->entityManager->find($this->userEntityClass, $code->userId);
        if (false === $user instanceof AnzuUser || false === $user->isEnabled()) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
        }
        $this->currentUserProvider->setCurrentUser($user);

        $refreshToken = $this->secretFactory->createRefreshToken();
        $grant = $this->grantManager->create(
            $this->grantFactory->createFromCode(
                code: $code,
                user: $user,
                refreshTokenHash: AbstractMcpOAuthGrant::hashToken($refreshToken),
            )
        );
        $accessToken = $this->secretFactory->createAccessToken();
        try {
            $this->accessTokenStore->create(AbstractMcpOAuthGrant::hashToken($accessToken), $grant);
        } catch (RedisException $exception) {
            // Nobody holds the refresh token of this grant, so it would stay listed as a connection that cannot be used.
            $this->grantManager->revoke($grant);

            throw $exception;
        }
        $this->logger->info(self::LOG_MESSAGE_GRANT_CREATED, [
            'userId' => $user->getId(),
            'clientId' => $grant->getClientId(),
            'grantId' => $grant->getId(),
            'readTools' => $grant->getReadTools(),
            'explicitReadTools' => $grant->getExplicitReadTools(),
            'writeTools' => $grant->getWriteTools(),
        ]);
        $this->grantNotifier->notifyCreated($grant);

        return $this->createTokenResponse($accessToken, $refreshToken);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    private function refresh(McpOAuthParameters $parameters, string $clientId): McpOAuthTokenResponseDto
    {
        $plainRefreshToken = $parameters->findOne(McpOAuthParameters::REFRESH_TOKEN);
        if (null === $plainRefreshToken) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_REQUEST);
        }
        $refreshTokenHash = AbstractMcpOAuthGrant::hashToken($plainRefreshToken);
        $grant = $this->grantRepository->findOneByRefreshTokenHash($refreshTokenHash);
        if (null === $grant) {
            $this->revokeOnReuse($refreshTokenHash);

            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
        }
        $now = AnzuApp::date();
        $user = $grant->getUser();
        if (false === $grant->isActive($now)
            || $grant->getRefreshTokenExpiresAt() <= $now
            || false === $user->isEnabled()
            || StringHelper::isNotSame($grant->getClientId(), $clientId)
            || false === $this->metadataProvider->isResource($grant->getResource())
        ) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
        }
        $this->currentUserProvider->setCurrentUser($user);

        $accessToken = $this->secretFactory->createAccessToken();
        $accessTokenHash = AbstractMcpOAuthGrant::hashToken($accessToken);
        $refreshToken = $this->secretFactory->createRefreshToken();
        // Redis before the rotation: when Redis fails, the client still holds a refresh token that works.
        $this->accessTokenStore->create($accessTokenHash, $grant);
        $this->usedRefreshTokenStore->create(tokenHash: $refreshTokenHash, grant: $grant, rotatedAt: $now);
        try {
            $this->grantManager->rotateRefreshToken(
                grant: $grant,
                refreshTokenHash: AbstractMcpOAuthGrant::hashToken($refreshToken),
                refreshTokenExpiresAt: $this->grantFactory->createRefreshTokenExpiresAt(now: $now, grantExpiresAt: $grant->getExpiresAt()),
            );
        } catch (OptimisticLockException $exception) {
            // Two refreshes of one client raced; the other one rotated the token, so the grant stays.
            $this->accessTokenStore->delete($accessTokenHash);
            $this->logger->info(self::LOG_MESSAGE_REFRESH_RACE_LOST, $this->createGrantLogContext($grant));

            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT, $exception);
        }

        return $this->createTokenResponse($accessToken, $refreshToken);
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    private function revokeOnReuse(string $refreshTokenHash): void
    {
        $grant = $this->grantRepository->findOneByPreviousRefreshTokenHash($refreshTokenHash);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            $this->revokeAfterReuseGrace($grant, $grant->getRefreshTokenRotatedAt());

            return;
        }
        $usedRefreshToken = $this->usedRefreshTokenStore->findOneByTokenHash($refreshTokenHash);
        if (null === $usedRefreshToken) {
            return;
        }
        $grant = $this->grantRepository->find($usedRefreshToken->grantId);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            $this->revokeAfterReuseGrace($grant, $usedRefreshToken->rotatedAt);
        }
    }

    private function revokeAfterReuseGrace(AbstractMcpOAuthGrant $grant, DateTimeImmutable $rotatedAt): void
    {
        $graceEnd = $rotatedAt->modify(sprintf('+%d seconds', self::REFRESH_TOKEN_REUSE_GRACE_SECONDS));
        if ($grant->isRevoked()) {
            return;
        }
        if (AnzuApp::date() <= $graceEnd) {
            $this->logger->info(self::LOG_MESSAGE_REUSED_IN_GRACE, $this->createGrantLogContext($grant));

            return;
        }
        $this->currentUserProvider->setCurrentUser($grant->getUser());
        $this->grantFacade->revoke($grant);
        $this->logger->warning(self::LOG_MESSAGE_GRANT_REVOKED_ON_REUSE, [
            ...$this->createGrantLogContext($grant),
            'rotatedAt' => $rotatedAt->format(DATE_ATOM),
        ]);
    }

    /**
     * @return array{userId: int|null, clientId: string, grantId: int|null}
     */
    private function createGrantLogContext(AbstractMcpOAuthGrant $grant): array
    {
        return [
            'userId' => $grant->getUser()->getId(),
            'clientId' => $grant->getClientId(),
            'grantId' => $grant->getId(),
        ];
    }

    private function isCodeVerifierMatching(McpOAuthCodeDto $code, string $codeVerifier): bool
    {
        $challenge = hash(algo: 'sha256', data: $codeVerifier, binary: true) |> new JoseEncoder()->base64UrlEncode(...);

        return hash_equals($code->codeChallenge, $challenge);
    }

    private function createTokenResponse(string $accessToken, string $refreshToken): McpOAuthTokenResponseDto
    {
        return new McpOAuthTokenResponseDto(
            accessToken: $accessToken,
            expiresIn: $this->configuration->accessTokenLifetime,
            refreshToken: $refreshToken,
        );
    }
}
