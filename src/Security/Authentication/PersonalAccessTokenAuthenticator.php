<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

final class PersonalAccessTokenAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    public const string TOOL_SCOPE_ATTRIBUTE = 'personal_access_token_tool_scope';
    public const string MCP_CONNECTION_ATTRIBUTE = 'mcp_connection';

    private const int LAST_USED_THROTTLE_SECONDS = 300;
    private const string AUTHORIZATION_HEADER = 'Authorization';
    private const string BEARER_PREFIX = 'Bearer ';
    private const string WWW_AUTHENTICATE_HEADER = 'WWW-Authenticate';
    private const string WWW_AUTHENTICATE_SCHEME = 'Bearer';
    private const string MESSAGE_MISSING_TOKEN = 'No personal access token was found in the request. Send it as '
        . '"Authorization: Bearer ' . AbstractPersonalAccessToken::TOKEN_PREFIX . '...". The header was absent, was '
        . 'stripped in transit, or carried a different kind of credential.';
    private const string MESSAGE_INVALID_TOKEN = 'The personal access token is invalid, revoked or expired, or its '
        . 'user is disabled. The header reached this application and was rejected.';

    public function __construct(
        private readonly PersonalAccessTokenRepository $personalAccessTokenRepo,
        private readonly PersonalAccessTokenManager $personalAccessTokenManager,
    ) {
    }

    public function supports(Request $request): bool
    {
        $header = (string) $request->headers->get(self::AUTHORIZATION_HEADER);
        if (false === $this->hasBearerScheme($header)) {
            return false;
        }

        return str_starts_with($this->extractPlainToken($header), AbstractPersonalAccessToken::TOKEN_PREFIX);
    }

    public function authenticate(Request $request): Passport
    {
        $plainToken = $this->extractPlainToken(
            (string) $request->headers->get(self::AUTHORIZATION_HEADER)
        );
        $personalAccessToken = $this->personalAccessTokenRepo->findOneActiveByTokenHash(
            AbstractPersonalAccessToken::hashToken($plainToken)
        );
        if (null === $personalAccessToken) {
            throw new AuthenticationException('Invalid personal access token!');
        }

        $user = $personalAccessToken->getUser();
        if (false === $user->isEnabled()) {
            throw new AuthenticationException(sprintf('User (%d) is not active or is disabled!', (int) $user->getId()));
        }

        $this->updateLastUsedAtThrottled($personalAccessToken);

        $passport = new SelfValidatingPassport(
            new UserBadge((string) $user->getId(), static fn (): AnzuUser => $user)
        );
        $passport->setAttribute(
            self::TOOL_SCOPE_ATTRIBUTE,
            new McpToolScope(
                readToolNames: $personalAccessToken->getReadTools(),
                writeToolNames: $personalAccessToken->getWriteTools(),
                explicitToolNames: $personalAccessToken->getExplicitReadTools(),
            ),
        );
        $passport->setAttribute(self::MCP_CONNECTION_ATTRIBUTE, $personalAccessToken->getMcpConnection());

        return $passport;
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $token = parent::createToken($passport, $firewallName);
        $token->setAttribute(self::TOOL_SCOPE_ATTRIBUTE, $passport->getAttribute(self::TOOL_SCOPE_ATTRIBUTE));
        $token->setAttribute(self::MCP_CONNECTION_ATTRIBUTE, $passport->getAttribute(self::MCP_CONNECTION_ATTRIBUTE));

        return $token;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return $this->createUnauthorizedResponse(self::MESSAGE_INVALID_TOKEN);
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        return $this->createUnauthorizedResponse(self::MESSAGE_MISSING_TOKEN);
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

    private function hasBearerScheme(string $header): bool
    {
        return str_starts_with(strtolower($header), strtolower(self::BEARER_PREFIX));
    }

    private function extractPlainToken(string $header): string
    {
        return trim(substr($header, strlen(self::BEARER_PREFIX)));
    }

    private function updateLastUsedAtThrottled(AbstractPersonalAccessToken $personalAccessToken): void
    {
        if (AnzuApp::isReadOnlyMode()) {
            return;
        }
        $lastUsedAt = $personalAccessToken->getLastUsedAt();
        $throttleThreshold = AnzuApp::date(sprintf('-%d seconds', self::LAST_USED_THROTTLE_SECONDS));
        if ($lastUsedAt instanceof DateTimeImmutable && $lastUsedAt > $throttleThreshold) {
            return;
        }
        $this->personalAccessTokenManager->updateLastUsedAt($personalAccessToken);
    }
}
