<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Exception\McpTokenAuthenticationException;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;

final class PersonalAccessTokenAuthenticator extends AbstractMcpTokenAuthenticator
{
    private const string WWW_AUTHENTICATE_SCHEME = 'Bearer';
    private const string MESSAGE_MISSING_TOKEN = 'No personal access token was found in the request. Send it as '
        . '"Authorization: Bearer ' . AbstractPersonalAccessToken::TOKEN_PREFIX . '...". The header was absent, was '
        . 'stripped in transit, or carried a different kind of credential.';
    private const string MESSAGE_INVALID_TOKEN = 'The personal access token is invalid, revoked or expired, or its '
        . 'user is disabled. The header reached this application and was rejected.';

    public function __construct(
        private readonly PersonalAccessTokenRepository $personalAccessTokenRepo,
        private readonly PersonalAccessTokenManager $personalAccessTokenManager,
        private readonly McpTokenUtil $tokenUtil,
        private readonly LoggerInterface $logger,
        private readonly ?McpOAuthRateLimiter $rateLimiter = null,
    ) {
    }

    public function authenticate(Request $request): Passport
    {
        $plainToken = $this->tokenUtil->createPlainTokenFromValue(McpTokenKind::PersonalAccessToken, $this->extractPlainToken($request))
            ?? throw $this->reject($request, McpTokenFailure::createForPersonalAccessToken(McpTokenFailureReason::MalformedToken));
        $personalAccessToken = $plainToken->isLegacy()
            ? ($this->tokenUtil->createLegacyTokenHash($plainToken) |> $this->personalAccessTokenRepo->findOneByTokenHash(...))
            : $this->personalAccessTokenRepo->findOneBySelector((string) $plainToken->selector);
        if (null === $personalAccessToken) {
            throw $this->reject($request, McpTokenFailure::createForPersonalAccessToken(McpTokenFailureReason::UnknownToken));
        }
        $user = $personalAccessToken->getUser();
        $reason = $this->findFailureReason(personalAccessToken: $personalAccessToken, plainToken: $plainToken, user: $user);
        if ($reason instanceof McpTokenFailureReason) {
            throw $this->reject($request, McpTokenFailure::createForPersonalAccessToken($reason, $personalAccessToken));
        }
        if ($this->isLastUsedAtOutdated($personalAccessToken->getLastUsedAt(), AnzuApp::date())) {
            $this->personalAccessTokenManager->updateLastUsedAt($personalAccessToken);
        }

        return $this->createPassport(
            user: $user,
            toolScope: new McpToolScope(
                readToolNames: $personalAccessToken->getReadTools(),
                writeToolNames: $personalAccessToken->getWriteTools(),
                explicitToolNames: $personalAccessToken->getExplicitReadTools(),
            ),
            mcpConnection: $personalAccessToken->getMcpConnection(),
        );
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return $this->createUnauthorizedResponse(self::MESSAGE_INVALID_TOKEN);
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        return $this->createUnauthorizedResponse(self::MESSAGE_MISSING_TOKEN);
    }

    protected function getTokenPrefix(): string
    {
        return AbstractPersonalAccessToken::TOKEN_PREFIX;
    }

    private function findFailureReason(
        AbstractPersonalAccessToken $personalAccessToken,
        McpPlainToken $plainToken,
        AnzuUser $user,
    ): ?McpTokenFailureReason {
        if (false === $plainToken->isLegacy()
            && false === $this->tokenUtil->isTokenHashMatching(expectedHash: $personalAccessToken->getTokenHash(), token: $plainToken, userId: (int) $user->getId())
        ) {
            return McpTokenFailureReason::InvalidSecret;
        }
        if ($personalAccessToken->isRevoked()) {
            return McpTokenFailureReason::Revoked;
        }
        if ($personalAccessToken->isExpired()) {
            return McpTokenFailureReason::Expired;
        }
        if (false === $user->isEnabled()) {
            return McpTokenFailureReason::UserDisabled;
        }

        return null;
    }

    private function reject(Request $request, McpTokenFailure $failure): McpTokenAuthenticationException
    {
        return $this->rejectWith(
            request: $request,
            failure: $failure,
            rateLimiter: $this->rateLimiter,
            logger: $this->logger,
            message: 'Invalid personal access token!',
        );
    }

    private function createUnauthorizedResponse(string $message): JsonResponse
    {
        return new JsonResponse(
            [
                'message' => $message,
            ],
            Response::HTTP_UNAUTHORIZED,
            [
                self::WWW_AUTHENTICATE_HEADER => self::WWW_AUTHENTICATE_SCHEME,
            ]
        );
    }
}
