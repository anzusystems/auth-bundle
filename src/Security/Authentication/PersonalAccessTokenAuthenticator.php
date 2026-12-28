<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\McpConnection\Checker\McpTokenFailureLogChecker;
use AnzuSystems\AuthBundle\Domain\McpConnection\Resolver\McpTokenCredentialResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Exception\McpTokenAuthenticationException;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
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
    private const int LOGGED_ROUTE_PARAM_MAX_LENGTH = 255;

    /**
     * @param list<string> $loggedRouteParams names of the route parameters saved with a refusal
     */
    public function __construct(
        private readonly McpTokenCredentialResolver $credentialResolver,
        private readonly PersonalAccessTokenManager $personalAccessTokenManager,
        private readonly McpTokenUtil $tokenUtil,
        private readonly McpTokenFailureLogChecker $failureLogChecker,
        private readonly LoggerInterface $logger,
        private readonly ApiLogCollector $apiLogCollector,
        private readonly ApiLogChannel $channel = ApiLogChannel::Mcp,
        private readonly array $loggedRouteParams = [],
    ) {
    }

    public function authenticate(Request $request): Passport
    {
        $plainToken = $this->tokenUtil->createPlainTokenFromValue(McpTokenKind::PersonalAccessToken, $this->extractPlainToken($request))
            ?? throw $this->reject($request, McpTokenFailure::createForPersonalAccessToken(McpTokenFailureReason::MalformedToken));
        $personalAccessToken = $this->credentialResolver->resolvePersonalAccessToken($plainToken);
        if (null === $personalAccessToken) {
            throw $this->reject($request, McpTokenFailure::createForPersonalAccessToken(McpTokenFailureReason::UnknownToken));
        }
        $user = $personalAccessToken->getUser();
        $reason = $this->findFailureReason(request: $request, personalAccessToken: $personalAccessToken, plainToken: $plainToken);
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
        $this->recordAuthFailure(exception: $exception, apiLogCollector: $this->apiLogCollector);

        return $this->createUnauthorizedResponse(self::MESSAGE_INVALID_TOKEN);
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        if ($this->channel->isNot(ApiLogChannel::Mcp)) {
            $this->recordAuthFailure(
                exception: $this->reject($request, $this->createEntryPointFailure($request)),
                apiLogCollector: $this->apiLogCollector,
            );
        }

        return $this->createUnauthorizedResponse(self::MESSAGE_MISSING_TOKEN);
    }

    protected function getTokenPrefix(): string
    {
        return AbstractPersonalAccessToken::TOKEN_PREFIX;
    }

    private function findFailureReason(
        Request $request,
        AbstractPersonalAccessToken $personalAccessToken,
        McpPlainToken $plainToken,
    ): ?McpTokenFailureReason {
        if (false === $this->credentialResolver->isSecretMatching(credential: $personalAccessToken, token: $plainToken)) {
            return McpTokenFailureReason::InvalidSecret;
        }
        if ($personalAccessToken->getChannel()->isNot($this->channel)) {
            return McpTokenFailureReason::ChannelMismatch;
        }
        if ($personalAccessToken->isRevoked()) {
            return McpTokenFailureReason::Revoked;
        }
        if ($personalAccessToken->isExpired()) {
            return McpTokenFailureReason::Expired;
        }
        if (false === $personalAccessToken->getUser()->isEnabled()) {
            return McpTokenFailureReason::UserDisabled;
        }
        if (false === $personalAccessToken->isIpAllowed($request->getClientIp())) {
            return McpTokenFailureReason::IpNotAllowed;
        }

        return null;
    }

    private function reject(Request $request, McpTokenFailure $failure): McpTokenAuthenticationException
    {
        return $this->rejectWith(
            request: $request,
            failure: $failure->withRequestContext(channel: $this->channel, params: $this->findLoggedRouteParams($request)),
            failureLogChecker: $this->failureLogChecker,
            logger: $this->logger,
            message: 'Invalid personal access token!',
        );
    }

    /**
     * @return array<string, string>|null
     */
    private function findLoggedRouteParams(Request $request): ?array
    {
        $params = array_intersect_key(
            (array) $request->attributes->get('_route_params'),
            array_flip($this->loggedRouteParams),
        );

        if (empty($params)) {
            return null;
        }

        return array_map(
            static fn (mixed $value): string => mb_substr(string: (string) $value, start: 0, length: self::LOGGED_ROUTE_PARAM_MAX_LENGTH),
            $params,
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
