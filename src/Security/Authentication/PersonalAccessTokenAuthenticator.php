<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScope;
use AnzuSystems\Contracts\AnzuApp;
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
    ) {
    }

    public function authenticate(Request $request): Passport
    {
        $personalAccessToken = $this->extractPlainToken($request)
            |> AbstractPersonalAccessToken::hashToken(...)
            |> $this->personalAccessTokenRepo->findOneActiveByTokenHash(...);
        if (null === $personalAccessToken) {
            throw new AuthenticationException('Invalid personal access token!');
        }
        $user = $personalAccessToken->getUser();
        $this->assertUserEnabled($user);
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
