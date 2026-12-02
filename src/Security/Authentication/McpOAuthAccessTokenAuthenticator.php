<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use RedisException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\UserAuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

final class McpOAuthAccessTokenAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    private const int LAST_USED_THROTTLE_SECONDS = 300;
    private const string AUTHORIZATION_HEADER = 'Authorization';
    private const string BEARER_PREFIX = 'Bearer ';
    private const string WWW_AUTHENTICATE_HEADER = 'WWW-Authenticate';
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
    ) {
    }

    public function supports(Request $request): bool
    {
        $header = (string) $request->headers->get(self::AUTHORIZATION_HEADER);
        if (false === str_starts_with(strtolower($header), strtolower(self::BEARER_PREFIX))) {
            return false;
        }

        return str_starts_with($this->extractPlainToken($header), AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX);
    }

    public function authenticate(Request $request): Passport
    {
        $tokenHash = AbstractMcpOAuthGrant::hashToken(
            $this->extractPlainToken((string) $request->headers->get(self::AUTHORIZATION_HEADER))
        );
        try {
            $grantId = $this->accessTokenStore->findGrantIdByTokenHash($tokenHash);
        } catch (RedisException $exception) {
            // A 401 would make every client refresh and rotate its tokens at once.
            throw new ServiceUnavailableHttpException(
                retryAfter: McpOAuthResponseFactory::RETRY_AFTER_SECONDS,
                previous: $exception,
            );
        }
        $grant = is_int($grantId) ? $this->grantRepository->find($grantId) : null;
        $now = AnzuApp::date();
        if (false === $grant instanceof AbstractMcpOAuthGrant
            || false === $grant->isActive($now)
            || StringHelper::isNotSame($grant->getResource(), $this->metadataProvider->provideResource())
        ) {
            throw new AuthenticationException('Invalid MCP OAuth access token!');
        }
        $user = $grant->getUser();
        if (false === $user->isEnabled()) {
            throw new AuthenticationException(sprintf('User (%d) is not active or is disabled!', (int) $user->getId()));
        }
        $this->updateLastUsedAtThrottled($grant, $now);

        $passport = new SelfValidatingPassport(
            new UserBadge((string) $user->getId(), static fn (): AnzuUser => $user)
        );
        $passport->setAttribute(
            PersonalAccessTokenAuthenticator::TOOL_SCOPE_ATTRIBUTE,
            new McpToolScope(
                readToolNames: $grant->getReadTools(),
                writeToolNames: $this->canConnectWithWriteTools($user) ? $grant->getWriteTools() : [],
                explicitToolNames: $grant->getExplicitReadTools(),
            ),
        );
        $passport->setAttribute(PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE, $grant->getMcpConnection());

        return $passport;
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $token = parent::createToken($passport, $firewallName);
        $token->setAttribute(
            PersonalAccessTokenAuthenticator::TOOL_SCOPE_ATTRIBUTE,
            $passport->getAttribute(PersonalAccessTokenAuthenticator::TOOL_SCOPE_ATTRIBUTE),
        );
        $token->setAttribute(
            PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE,
            $passport->getAttribute(PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE),
        );

        return $token;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null;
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
        return $this->createUnauthorizedResponse(
            message: self::MESSAGE_MISSING_TOKEN,
            wwwAuthenticate: $this->createWwwAuthenticate(),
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

    private function updateLastUsedAtThrottled(AbstractMcpOAuthGrant $grant, DateTimeImmutable $now): void
    {
        if (AnzuApp::isReadOnlyMode()
            || $grant->getLastUsedAt() > $now->modify(sprintf('-%d seconds', self::LAST_USED_THROTTLE_SECONDS))
        ) {
            return;
        }
        $this->grantManager->updateLastUsedAt($grant, $now);
    }

    private function extractPlainToken(string $header): string
    {
        return trim(substr($header, strlen(self::BEARER_PREFIX)));
    }
}
