<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\AuthBundle\Exception\McpTokenAuthenticationException;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

abstract class AbstractMcpTokenAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    public const string TOOL_SCOPE_ATTRIBUTE = 'personal_access_token_tool_scope';
    public const string MCP_CONNECTION_ATTRIBUTE = 'mcp_connection';

    protected const string WWW_AUTHENTICATE_HEADER = 'WWW-Authenticate';

    private const int LAST_USED_THROTTLE_SECONDS = 300;
    private const string AUTHORIZATION_HEADER = 'Authorization';
    private const string BEARER_PREFIX = 'Bearer ';

    public function supports(Request $request): bool
    {
        if (false === $this->hasBearerHeader($request)) {
            return false;
        }

        return str_starts_with($this->extractPlainToken($request), $this->getTokenPrefix());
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

    abstract protected function getTokenPrefix(): string;

    protected function extractPlainToken(Request $request): string
    {
        return substr((string) $request->headers->get(self::AUTHORIZATION_HEADER), strlen(self::BEARER_PREFIX))
            |> trim(...);
    }

    protected function hasBearerHeader(Request $request): bool
    {
        $header = (string) $request->headers->get(self::AUTHORIZATION_HEADER);

        return str_starts_with(strtolower($header), strtolower(self::BEARER_PREFIX));
    }

    protected function isFailureLogged(Request $request, McpTokenFailure $failure, ?McpOAuthRateLimiter $rateLimiter): bool
    {
        if ($rateLimiter instanceof McpOAuthRateLimiter) {
            return $rateLimiter->isAcceptedForTokenFailureLog(request: $request, failure: $failure);
        }

        return $failure->isLimitedByConnection();
    }

    protected function rejectWith(
        Request $request,
        McpTokenFailure $failure,
        ?McpOAuthRateLimiter $rateLimiter,
        LoggerInterface $logger,
        string $message,
    ): McpTokenAuthenticationException {
        if (false === $this->isFailureLogged(request: $request, failure: $failure, rateLimiter: $rateLimiter)) {
            return new McpTokenAuthenticationException(message: $message, apiLogAuthFailure: null);
        }
        $logger->info(McpTokenFailure::LOG_MESSAGE, $failure->toLogContext());

        return new McpTokenAuthenticationException(message: $message, apiLogAuthFailure: $failure->toApiLogAuthFailure());
    }

    protected function isLastUsedAtOutdated(?DateTimeImmutable $lastUsedAt, DateTimeImmutable $now): bool
    {
        if (AnzuApp::isReadOnlyMode()) {
            return false;
        }

        return null === $lastUsedAt
            || $lastUsedAt <= $now->modify(sprintf('-%d seconds', self::LAST_USED_THROTTLE_SECONDS));
    }

    protected function createPassport(AnzuUser $user, McpToolScope $toolScope, McpConnection $mcpConnection): Passport
    {
        $passport = new SelfValidatingPassport(
            new UserBadge((string) $user->getId(), static fn (): AnzuUser => $user)
        );
        $passport->setAttribute(self::TOOL_SCOPE_ATTRIBUTE, $toolScope);
        $passport->setAttribute(self::MCP_CONNECTION_ATTRIBUTE, $mcpConnection);

        return $passport;
    }
}
