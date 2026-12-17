<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Exception\McpTokenAuthenticationException;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Psr\Log\LoggerInterface;
use RedisException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\Security\Core\Authorization\UserAuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;

final class McpOAuthAccessTokenAuthenticator extends AbstractMcpTokenAuthenticator
{
    private const string WWW_AUTHENTICATE_FORMAT = 'Bearer resource_metadata="%s", scope="%s"';
    private const string WWW_AUTHENTICATE_INVALID_TOKEN = ', error="invalid_token"';
    private const string MESSAGE_MISSING_TOKEN = 'No access token was found. Connect the client through OAuth: '
        . 'the WWW-Authenticate header names the resource metadata.';
    private const string MESSAGE_INVALID_TOKEN = 'The access token is invalid or expired, its connection was revoked, '
        . 'or its user is disabled. Refresh the token or connect again.';

    public function __construct(
        private readonly McpOAuthAccessTokenStore $accessTokenStore,
        private readonly McpOAuthGrantRepository $grantRepository,
        private readonly McpOAuthServerMetadataProvider $metadataProvider,
        private readonly McpOAuthGrantManager $grantManager,
        private readonly UserAuthorizationCheckerInterface $userAuthorizationChecker,
        private readonly McpTokenUtil $tokenUtil,
        private readonly McpTokenConfiguration $tokenConfiguration,
        private readonly LoggerInterface $logger,
        private readonly McpOAuthRateLimiter $rateLimiter,
        private readonly ApiLogCollector $apiLogCollector,
    ) {
    }

    public function authenticate(Request $request): Passport
    {
        $accessToken = $this->tokenUtil->createPlainTokenFromValue(McpTokenKind::AccessToken, $this->extractPlainToken($request))
            ?? throw $this->reject(request: $request, reason: McpTokenFailureReason::MalformedToken);
        $now = AnzuApp::date();
        $grant = $accessToken->isLegacy()
            ? $this->findGrantByLegacyToken(request: $request, accessToken: $accessToken)
            : $this->findGrantByToken(request: $request, accessToken: $accessToken, now: $now);
        $reason = $this->findFailureReason(grant: $grant, now: $now);
        if ($reason instanceof McpTokenFailureReason) {
            throw $this->reject(request: $request, reason: $reason, grant: $grant);
        }
        $user = $grant->getUser();
        if ($this->isLastUsedAtToUpdate(grant: $grant, now: $now)) {
            $this->grantManager->updateLastUsedAt($grant, $now);
        }

        return $this->createPassport(
            user: $user,
            toolScope: new McpToolScope(
                readToolNames: $grant->getReadTools(),
                writeToolNames: $this->canConnectWithWriteTools($user) ? $grant->getWriteTools() : [],
                explicitToolNames: $grant->getExplicitReadTools(),
            ),
            mcpConnection: $grant->getMcpConnection(),
        );
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return $this->createUnauthorizedResponse(
            message: self::MESSAGE_INVALID_TOKEN,
            wwwAuthenticate: $this->createWwwAuthenticate() . self::WWW_AUTHENTICATE_INVALID_TOKEN,
        );
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        $failure = $this->createEntryPointFailure($request);
        if ($this->rateLimiter->isAcceptedForTokenFailureLog(request: $request, failure: $failure)) {
            $this->apiLogCollector->recordAuthFailure($failure->toApiLogAuthFailure());
        }

        return $this->createUnauthorizedResponse(
            message: self::MESSAGE_MISSING_TOKEN,
            wwwAuthenticate: $this->createWwwAuthenticate(),
        );
    }

    protected function getTokenPrefix(): string
    {
        return AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX;
    }

    private function findGrantByToken(Request $request, McpPlainToken $accessToken, DateTimeImmutable $now): AbstractMcpOAuthGrant
    {
        $grant = $this->grantRepository->findOneBySelector((string) $accessToken->selector)
            ?? throw $this->reject(request: $request, reason: McpTokenFailureReason::UnknownToken);
        $accessTokenHash = $grant->getAccessTokenHash();
        if (null === $accessTokenHash
            || false === $this->tokenUtil->isTokenHashMatching(expectedHash: $accessTokenHash, token: $accessToken, userId: (int) $grant->getUser()->getId())
        ) {
            throw $this->reject(request: $request, reason: McpTokenFailureReason::InvalidSecret, grant: $grant);
        }
        if (false === $grant->isRevoked() && $grant->getAccessTokenExpiresAt() <= $now) {
            throw $this->reject(request: $request, reason: McpTokenFailureReason::Expired, grant: $grant);
        }

        return $grant;
    }

    private function findGrantByLegacyToken(Request $request, McpPlainToken $accessToken): AbstractMcpOAuthGrant
    {
        if ($this->tokenConfiguration->tokenFormat->is(McpTokenFormat::New)) {
            throw $this->reject(request: $request, reason: McpTokenFailureReason::LegacyTokenRejected);
        }
        try {
            $grantId = $this->tokenUtil->createLegacyTokenHash($accessToken) |> $this->accessTokenStore->findGrantIdByTokenHash(...);
        } catch (RedisException $exception) {
            // A 401 would make every client refresh and rotate its tokens at once.
            throw new ServiceUnavailableHttpException(
                retryAfter: McpOAuthResponseFactory::RETRY_AFTER_SECONDS,
                previous: $exception,
            );
        }
        $grant = is_int($grantId) ? $this->grantRepository->find($grantId) : null;
        if (false === $grant instanceof AbstractMcpOAuthGrant) {
            throw $this->reject(request: $request, reason: McpTokenFailureReason::UnknownToken);
        }

        return $grant;
    }

    private function findFailureReason(AbstractMcpOAuthGrant $grant, DateTimeImmutable $now): ?McpTokenFailureReason
    {
        if ($grant->isRevoked()) {
            return McpTokenFailureReason::Revoked;
        }
        if (false === $grant->isActive($now)) {
            return McpTokenFailureReason::Expired;
        }
        if (false === $this->metadataProvider->isResource($grant->getResource())) {
            return McpTokenFailureReason::ResourceMismatch;
        }
        if (false === $grant->getUser()->isEnabled()) {
            return McpTokenFailureReason::UserDisabled;
        }

        return null;
    }

    /**
     * The first use after every rotation is written despite the throttle: a reuse of the rotated refresh token
     * within its grace period revokes the grant only when the grant verified an access token or rotated again since
     * that rotation.
     */
    private function isLastUsedAtToUpdate(AbstractMcpOAuthGrant $grant, DateTimeImmutable $now): bool
    {
        return $this->isLastUsedAtOutdated($grant->getLastUsedAt(), $now)
            || (false === AnzuApp::isReadOnlyMode() && $grant->getLastUsedAt() < $grant->getRefreshTokenRotatedAt());
    }

    private function reject(Request $request, McpTokenFailureReason $reason, ?AbstractMcpOAuthGrant $grant = null): McpTokenAuthenticationException
    {
        return $this->rejectWith(
            request: $request,
            failure: McpTokenFailure::createForGrant(reason: $reason, kind: McpTokenKind::AccessToken, grant: $grant),
            rateLimiter: $this->rateLimiter,
            logger: $this->logger,
            message: 'Invalid MCP OAuth access token!',
        );
    }

    private function createEntryPointFailure(Request $request): McpTokenFailure
    {
        if (false === $this->hasBearerHeader($request)) {
            return McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MissingToken, kind: null);
        }

        return McpTokenFailure::createWithoutConnection(
            reason: McpTokenFailureReason::MalformedToken,
            kind: McpTokenKind::findByToken($this->extractPlainToken($request)),
        );
    }

    private function createWwwAuthenticate(): string
    {
        return sprintf(
            self::WWW_AUTHENTICATE_FORMAT,
            $this->metadataProvider->provideResourceMetadataUrl(),
            AbstractMcpOAuthGrant::SCOPE,
        );
    }

    private function createUnauthorizedResponse(string $message, string $wwwAuthenticate): JsonResponse
    {
        return new JsonResponse(
            data: [
                'message' => $message,
            ],
            status: Response::HTTP_UNAUTHORIZED,
            headers: [
                self::WWW_AUTHENTICATE_HEADER => $wwwAuthenticate,
            ]
        );
    }

    /**
     * The consent checks the permission only once, so a user who lost it keeps no write tools in older connections.
     */
    private function canConnectWithWriteTools(AnzuUser $user): bool
    {
        return $this->userAuthorizationChecker->isGrantedForUser($user, McpPermission::MCP_CONNECT_WITH_WRITE_TOOLS);
    }
}
