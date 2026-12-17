<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Domain\McpConnection\Checker\McpTokenFailureLogChecker;
use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpConnection\Resolver\McpTokenCredentialResolver;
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
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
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
use Symfony\Component\HttpFoundation\RequestStack;

final readonly class McpOAuthTokenFacade
{
    public const int REFRESH_TOKEN_REUSE_GRACE_SECONDS = 60;
    public const string LOG_MESSAGE_GRANT_CREATED = 'MCP OAuth connection created.';
    public const string LOG_MESSAGE_GRANT_REVOKED_ON_REUSE = 'MCP OAuth connection revoked: a rotated refresh token was used again.';
    public const string LOG_MESSAGE_REFRESH_RACE_LOST = 'MCP OAuth refresh refused: another refresh of the connection rotated the token at the same time.';
    public const string LOG_MESSAGE_REUSED_IN_GRACE = 'MCP OAuth refresh refused: a rotated refresh token was used again within the grace period.';
    public const string LOG_MESSAGE_REFRESHED_WITHOUT_ROTATION = 'MCP OAuth connection refreshed without rotation.';
    public const string LOG_MESSAGE_EARLY_REFRESH_WITHOUT_ROTATION = 'MCP OAuth early refresh of a non-rotating connection.';

    private const string CODE_VERIFIER_PATTERN = '~^[A-Za-z0-9\-._\~]{43,128}$~';
    private const string CODE_PATTERN = '~^' . McpOAuthSecretFactory::SECRET_REQUIREMENT . '\z~';

    /**
     * @param class-string<AnzuUser> $userEntityClass
     */
    public function __construct(
        private McpOAuthConfiguration $configuration,
        private McpOAuthServerMetadataProvider $metadataProvider,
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
        private McpTokenUtil $tokenUtil,
        private McpTokenConfiguration $tokenConfiguration,
        private ApiLogCollector $apiLogCollector,
        private McpConnectionEventFacade $connectionEventFacade,
        private McpTokenFailureLogChecker $failureLogChecker,
        private McpTokenCredentialResolver $credentialResolver,
        private RequestStack $requestStack,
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
        if (1 !== preg_match(self::CODE_PATTERN, $plainCode)) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
        }
        $code = $this->codeStore->consumeOneByCode($plainCode);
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

        $isNewFormat = $this->isNewFormatFor($code->clientId);
        $selector = $this->tokenUtil->createSelector();
        $accessToken = $this->createToken(kind: McpTokenKind::AccessToken, selector: $selector, isNewFormat: $isNewFormat);
        $refreshToken = $this->createToken(kind: McpTokenKind::RefreshToken, selector: $selector, isNewFormat: $isNewFormat);
        $userId = (int) $user->getId();
        $grant = $this->grantFactory->createFromCode(
            code: $code,
            user: $user,
            selector: $selector,
            refreshTokenHash: $this->tokenUtil->createTokenHash($refreshToken, $userId),
            accessTokenHash: $isNewFormat ? $this->tokenUtil->createTokenHash($accessToken, $userId) : null,
        ) |> $this->grantManager->create(...);
        if (false === $isNewFormat) {
            try {
                $this->accessTokenStore->create($this->tokenUtil->createLegacyTokenHash($accessToken), $grant);
            } catch (RedisException $exception) {
                $this->grantManager->revoke($grant);

                throw $exception;
            }
        }
        $this->logger->info(self::LOG_MESSAGE_GRANT_CREATED, [
            ...$this->grantFacade->createLogContext($grant),
            'readTools' => $grant->getReadTools(),
            'explicitReadTools' => $grant->getExplicitReadTools(),
            'writeTools' => $grant->getWriteTools(),
        ]);
        $this->grantNotifier->notifyCreated($grant);
        $this->connectionEventFacade->recordCreated($grant->getMcpConnection(), $userId);

        return $this->createTokenResponse(accessToken: $accessToken, refreshToken: $refreshToken);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    private function refresh(McpOAuthParameters $parameters, string $clientId): McpOAuthTokenResponseDto
    {
        $value = $parameters->findOne(McpOAuthParameters::REFRESH_TOKEN)
            ?? throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_REQUEST);
        $refreshToken = $this->tokenUtil->createPlainTokenFromValue(McpTokenKind::RefreshToken, $value)
            ?? throw $this->reject(McpTokenFailureReason::MalformedToken);
        $grant = $refreshToken->isLegacy()
            ? $this->findCurrentGrantByLegacyToken($refreshToken)
            : $this->findCurrentGrant($refreshToken);
        $now = AnzuApp::date();
        $reason = $this->findRefreshFailureReason(grant: $grant, clientId: $clientId, now: $now);
        if ($reason instanceof McpTokenFailureReason) {
            throw $this->reject($reason, $grant);
        }
        $this->currentUserProvider->setCurrentUser($grant->getUser());
        if ($this->configuration->isNonRotatingClientId($grant->getClientId())) {
            return $this->extendRefreshToken(grant: $grant, refreshToken: $refreshToken, now: $now, clientIp: $parameters->clientIp);
        }

        return $this->rotateRefreshToken(grant: $grant, now: $now);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RedisException
     * @throws SerializerException
     */
    private function findCurrentGrant(McpPlainToken $refreshToken): AbstractMcpOAuthGrant
    {
        $grant = $this->credentialResolver->resolveGrant($refreshToken)
            ?? throw $this->reject(McpTokenFailureReason::UnknownToken);
        if ($this->credentialResolver->isSecretMatching(credential: $grant, token: $refreshToken)) {
            return $grant;
        }
        $refreshTokenHash = $this->tokenUtil->createTokenHash($refreshToken, (int) $grant->getUser()->getId());
        $previousRefreshTokenHash = $grant->getPreviousRefreshTokenHash();
        if (is_string($previousRefreshTokenHash) && hash_equals($previousRefreshTokenHash, $refreshTokenHash)) {
            $this->revokeAfterReuseGrace(grant: $grant, rotatedAt: $grant->getRefreshTokenRotatedAt(), isRotatedAgain: false);

            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
        }
        $usedRefreshToken = $this->usedRefreshTokenStore->findOneByTokenHash($refreshTokenHash);
        if (null === $usedRefreshToken || $usedRefreshToken->grantId !== $grant->getId()) {
            throw $this->reject(McpTokenFailureReason::InvalidSecret, $grant);
        }
        $this->revokeAfterReuseGrace(grant: $grant, rotatedAt: $usedRefreshToken->rotatedAt, isRotatedAgain: true);

        throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RedisException
     * @throws SerializerException
     */
    private function findCurrentGrantByLegacyToken(McpPlainToken $refreshToken): AbstractMcpOAuthGrant
    {
        $grant = $this->credentialResolver->resolveGrant($refreshToken);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            return $grant;
        }
        $this->revokeOnReuse($this->tokenUtil->createLegacyTokenHash($refreshToken));

        throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RedisException
     * @throws SerializerException
     */
    private function revokeOnReuse(string $refreshTokenHash): void
    {
        $grant = $this->grantRepository->findOneByPreviousRefreshTokenHash($refreshTokenHash);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            $this->revokeAfterReuseGrace(grant: $grant, rotatedAt: $grant->getRefreshTokenRotatedAt(), isRotatedAgain: false);

            return;
        }
        $usedRefreshToken = $this->usedRefreshTokenStore->findOneByTokenHash($refreshTokenHash)
            ?? throw $this->reject(McpTokenFailureReason::UnknownToken);
        $grant = $this->grantRepository->find($usedRefreshToken->grantId);
        if (false === $grant instanceof AbstractMcpOAuthGrant) {
            throw $this->reject(McpTokenFailureReason::UnknownToken);
        }
        $this->revokeAfterReuseGrace(grant: $grant, rotatedAt: $usedRefreshToken->rotatedAt, isRotatedAgain: true);
    }

    /**
     * Within the grace period a reuse only means two refreshes of one client, unless the grant was used since the
     * rotation: it verified an access token or rotated again, so the newer tokens are in use and the reused one was
     * stolen. A token found in the rotated list, not as the previous one, always rotated again: lastUsedAt in whole
     * seconds does not show a second rotation within two seconds. With token_format old the previous access tokens stay
     * valid in Redis, so a later use proves nothing and a reuse is only logged.
     *
     * @throws McpOAuthTokenException
     */
    private function revokeAfterReuseGrace(AbstractMcpOAuthGrant $grant, DateTimeImmutable $rotatedAt, bool $isRotatedAgain): void
    {
        $graceEnd = $rotatedAt->modify(sprintf('+%d seconds', self::REFRESH_TOKEN_REUSE_GRACE_SECONDS));
        if ($grant->isRevoked()) {
            throw $this->reject(McpTokenFailureReason::Revoked, $grant);
        }
        if (AnzuApp::date() <= $graceEnd
            && (
                $this->tokenConfiguration->tokenFormat->is(McpTokenFormat::Old)
                || (false === $isRotatedAgain && $grant->getLastUsedAt() < $rotatedAt)
            )
        ) {
            $this->logger->info(self::LOG_MESSAGE_REUSED_IN_GRACE, $this->grantFacade->createLogContext($grant));

            return;
        }
        $this->currentUserProvider->setCurrentUser($grant->getUser());
        $this->grantFacade->revoke(grant: $grant, cause: McpConnectionRevocationCause::createReuse());
        $this->logger->warning(self::LOG_MESSAGE_GRANT_REVOKED_ON_REUSE, [
            ...$this->grantFacade->createLogContext($grant),
            'rotatedAt' => $rotatedAt->format(DATE_ATOM),
            'lastUsedAt' => $grant->getLastUsedAt()->format(DATE_ATOM),
        ]);
    }

    private function findRefreshFailureReason(AbstractMcpOAuthGrant $grant, string $clientId, DateTimeImmutable $now): ?McpTokenFailureReason
    {
        if ($grant->isRevoked()) {
            return McpTokenFailureReason::Revoked;
        }
        if (false === $grant->isActive($now)) {
            return McpTokenFailureReason::Expired;
        }
        if (false === $grant->getUser()->isEnabled()) {
            return McpTokenFailureReason::UserDisabled;
        }
        if (StringHelper::isNotSame($grant->getClientId(), $clientId)) {
            return McpTokenFailureReason::ClientMismatch;
        }
        if (false === $this->metadataProvider->isResource($grant->getResource())) {
            return McpTokenFailureReason::ResourceMismatch;
        }

        return null;
    }

    private function reject(McpTokenFailureReason $reason, ?AbstractMcpOAuthGrant $grant = null): McpOAuthTokenException
    {
        $failure = McpTokenFailure::createForGrant(reason: $reason, kind: McpTokenKind::RefreshToken, grant: $grant);
        $this->logger->info(McpTokenFailure::LOG_MESSAGE, $failure->toLogContext());
        if ($this->failureLogChecker->isAccepted(request: $this->requestStack->getMainRequest(), failure: $failure)) {
            $this->apiLogCollector->recordAuthFailure($failure->toApiLogAuthFailure());
        }

        return new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    private function rotateRefreshToken(AbstractMcpOAuthGrant $grant, DateTimeImmutable $now): McpOAuthTokenResponseDto
    {
        $isNewFormat = $this->isNewFormatFor($grant->getClientId());
        $selector = $isNewFormat ? $grant->getSelector() ?? $this->tokenUtil->createSelector() : $grant->getSelector();
        $accessToken = $this->createToken(kind: McpTokenKind::AccessToken, selector: (string) $selector, isNewFormat: $isNewFormat);
        $refreshToken = $this->createToken(kind: McpTokenKind::RefreshToken, selector: (string) $selector, isNewFormat: $isNewFormat);
        $userId = (int) $grant->getUser()->getId();
        $legacyAccessTokenHash = $isNewFormat ? null : $this->tokenUtil->createLegacyTokenHash($accessToken);
        // Redis before the rotation: when Redis fails, the client still holds a refresh token that works.
        if (is_string($legacyAccessTokenHash)) {
            $this->accessTokenStore->create($legacyAccessTokenHash, $grant);
        }
        $this->usedRefreshTokenStore->create(tokenHash: $grant->getRefreshTokenHash(), grant: $grant, rotatedAt: $now);
        try {
            $this->grantManager->rotateRefreshToken(
                grant: $grant,
                selector: $selector,
                refreshTokenHash: $this->tokenUtil->createTokenHash($refreshToken, $userId),
                refreshTokenExpiresAt: $this->grantFactory->createRefreshTokenExpiresAt(now: $now, grantExpiresAt: $grant->getExpiresAt()),
                accessTokenHash: $isNewFormat ? $this->tokenUtil->createTokenHash($accessToken, $userId) : null,
                accessTokenExpiresAt: $isNewFormat ? $this->grantFactory->createAccessTokenExpiresAt($now) : null,
            );
        } catch (OptimisticLockException $exception) {
            if (is_string($legacyAccessTokenHash)) {
                $this->accessTokenStore->deleteByTokenHash($legacyAccessTokenHash);
            }
            $this->logger->info(self::LOG_MESSAGE_REFRESH_RACE_LOST, $this->grantFacade->createLogContext($grant));

            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_GRANT, $exception);
        }

        return $this->createTokenResponse(accessToken: $accessToken, refreshToken: $refreshToken);
    }

    /**
     * @throws McpOAuthTokenException
     * @throws RandomException
     */
    private function extendRefreshToken(
        AbstractMcpOAuthGrant $grant,
        McpPlainToken $refreshToken,
        DateTimeImmutable $now,
        ?string $clientIp,
    ): McpOAuthTokenResponseDto {
        $selector = $refreshToken->selector
            ?? throw $this->reject(McpTokenFailureReason::LegacyTokenRejected, $grant);
        $previousAccessTokenExpiresAt = $grant->getAccessTokenExpiresAt();
        $accessToken = $this->tokenUtil->createToken(McpTokenKind::AccessToken, $selector);
        try {
            $this->grantManager->extendRefreshToken(
                grant: $grant,
                refreshTokenExpiresAt: $this->grantFactory->createRefreshTokenExpiresAt(now: $now, grantExpiresAt: $grant->getExpiresAt()),
                accessTokenHash: $this->tokenUtil->createTokenHash($accessToken, (int) $grant->getUser()->getId()),
                accessTokenExpiresAt: $this->grantFactory->createAccessTokenExpiresAt($now),
            );
        } catch (OptimisticLockException $exception) {
            // invalid_grant would make the client drop the connection; this one keeps its refresh token and retries.
            $this->logger->info(self::LOG_MESSAGE_REFRESH_RACE_LOST, $this->grantFacade->createLogContext($grant));

            throw new McpOAuthTokenException(McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE, $exception);
        }
        $this->logRefreshWithoutRotation(grant: $grant, previousAccessTokenExpiresAt: $previousAccessTokenExpiresAt, now: $now, clientIp: $clientIp);

        return $this->createTokenResponse(accessToken: $accessToken, refreshToken: $refreshToken);
    }

    private function logRefreshWithoutRotation(
        AbstractMcpOAuthGrant $grant,
        ?DateTimeImmutable $previousAccessTokenExpiresAt,
        DateTimeImmutable $now,
        ?string $clientIp,
    ): void {
        $context = [
            ...$this->grantFacade->createLogContext($grant),
            'ip' => $clientIp,
            'accessTokenExpiresAt' => $previousAccessTokenExpiresAt?->format(DATE_ATOM),
        ];
        $this->logger->info(self::LOG_MESSAGE_REFRESHED_WITHOUT_ROTATION, $context);
        if ($previousAccessTokenExpiresAt instanceof DateTimeImmutable
            && $previousAccessTokenExpiresAt->getTimestamp() - $now->getTimestamp() > intdiv($this->configuration->accessTokenLifetime, 2)
        ) {
            $this->logger->warning(self::LOG_MESSAGE_EARLY_REFRESH_WITHOUT_ROTATION, $context);
        }
    }

    private function isNewFormatFor(string $clientId): bool
    {
        return $this->tokenConfiguration->tokenFormat->is(McpTokenFormat::New) || $this->configuration->isNonRotatingClientId($clientId);
    }

    /**
     * @throws RandomException
     */
    private function createToken(McpTokenKind $kind, string $selector, bool $isNewFormat): McpPlainToken
    {
        return $isNewFormat
            ? $this->tokenUtil->createToken($kind, $selector)
            : $this->tokenUtil->createLegacyToken($kind);
    }

    private function isCodeVerifierMatching(McpOAuthCodeDto $code, string $codeVerifier): bool
    {
        $challenge = hash(algo: 'sha256', data: $codeVerifier, binary: true) |> new JoseEncoder()->base64UrlEncode(...);

        return hash_equals($code->codeChallenge, $challenge);
    }

    private function createTokenResponse(McpPlainToken $accessToken, McpPlainToken $refreshToken): McpOAuthTokenResponseDto
    {
        return new McpOAuthTokenResponseDto(
            accessToken: $accessToken->value,
            expiresIn: $this->configuration->accessTokenLifetime,
            refreshToken: $refreshToken->value,
        );
    }
}
