<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthUsedRefreshTokenStore;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\AnzuTestKernel;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\GithubSecretScanningMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Kernel\AnzuKernel;
use AnzuSystems\Contracts\AnzuApp;
use Monolog\Level;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthOldTokenFormatTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string OLD_ACCESS_TOKEN_PATTERN = '~^anzu_mat_[0-9a-f]{64}\z~';
    private const string OLD_REFRESH_TOKEN_PATTERN = '~^anzu_mrt_[0-9a-f]{64}\z~';
    private const string OLD_PERSONAL_ACCESS_TOKEN_PATTERN = '~^anzu_pat_[0-9a-f]{64}\z~';
    private const string NEW_ACCESS_TOKEN_PATTERN = '~^anzu_mat_[0-9a-f]{16}_[0-9a-f]{64}\z~';
    private const string NEW_REFRESH_TOKEN_PATTERN = '~^anzu_mrt_[0-9a-f]{16}_[0-9a-f]{64}\z~';
    private const string SELECTOR_PATTERN = '~^[0-9a-f]{16}\z~';
    private const string IN_ONE_HOUR = '+1 hour';
    private const string LEAKED_TOKENS_URI = '/api/mcp/leaked-tokens';
    private const string GITHUB_LEAKED_TOKENS_URI = self::LEAKED_TOKENS_URI . '/github';

    public function testExchangeCodeIssuesTheOldFormat(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);

        self::assertMatchesRegularExpression(self::OLD_ACCESS_TOKEN_PATTERN, $tokens->accessToken);
        self::assertMatchesRegularExpression(self::OLD_REFRESH_TOKEN_PATTERN, $tokens->refreshToken);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        self::assertMatchesRegularExpression(self::SELECTOR_PATTERN, (string) $grant->getSelector());
        self::assertSame(hash('sha256', $tokens->refreshToken), $grant->getRefreshTokenHash());
        self::assertNull($grant->getAccessTokenHash());
        self::assertNull($grant->getAccessTokenExpiresAt());
        $accessTokenHash = hash('sha256', $tokens->accessToken);
        self::assertSame($grant->getId(), $this->getAccessTokenStore()->findGrantIdByTokenHash($accessTokenHash));
        self::assertEqualsWithDelta(
            self::getContainer()->get(McpOAuthConfiguration::class)->accessTokenLifetime,
            $this->getMcpOAuthRedis()->ttl(McpOAuthAccessTokenStore::KEY_PREFIX . $accessTokenHash),
            5,
        );
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($tokens->accessToken)->getStatusCode());
    }

    public function testRefreshKeepsTheOldFormat(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $refreshedTokens = $this->createTokenResponse($response);
        self::assertMatchesRegularExpression(self::OLD_ACCESS_TOKEN_PATTERN, $refreshedTokens->accessToken);
        self::assertMatchesRegularExpression(self::OLD_REFRESH_TOKEN_PATTERN, $refreshedTokens->refreshToken);
        $storedGrant = $this->getStoredGrant((int) $grant->getId());
        self::assertSame($grant->getSelector(), $storedGrant->getSelector());
        self::assertSame(hash('sha256', $refreshedTokens->refreshToken), $storedGrant->getRefreshTokenHash());
        self::assertNull($storedGrant->getAccessTokenHash());
        self::assertIsString($this->getMcpOAuthRedis()->get(McpOAuthUsedRefreshTokenStore::KEY_PREFIX . hash('sha256', $tokens->refreshToken)));
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($refreshedTokens->accessToken)->getStatusCode());
    }

    public function testReuseWithinTheGraceAfterAUseOfThePreviousAccessTokenKeepsTheGrant(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);
        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($tokens->accessToken)->getStatusCode());
        $grant = $this->getStoredGrant($grantId);
        self::assertGreaterThanOrEqual($grant->getRefreshTokenRotatedAt()->getTimestamp(), $grant->getLastUsedAt()->getTimestamp());

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertNull($this->getStoredGrant($grantId)->getRevokedAt());
        $this->assertInfoLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_REUSED_IN_GRACE, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
        ]);
    }

    public function testNewFormatRefreshTokenIsRefreshedToTheOldFormat(): void
    {
        $grant = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID)->refreshToken
            |> $this->findGrantByRefreshToken(...);
        $grantId = (int) $grant->getId();
        $refreshToken = $this->getTokenUtil()->createToken(McpTokenKind::RefreshToken, (string) $grant->getSelector());
        $accessToken = $this->getTokenUtil()->createToken(McpTokenKind::AccessToken, (string) $grant->getSelector());
        $this->stampGrant($grantId, [
            McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_HASH => $this->getTokenUtil()->createTokenHash($refreshToken, UserFixtures::TOKEN_MANAGER_ID),
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_HASH => $this->getTokenUtil()->createTokenHash($accessToken, UserFixtures::TOKEN_MANAGER_ID),
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => AnzuApp::date(self::IN_ONE_HOUR),
        ]);

        $response = $this->createRefreshFields($refreshToken->value) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $refreshedTokens = $this->createTokenResponse($response);
        self::assertMatchesRegularExpression(self::OLD_ACCESS_TOKEN_PATTERN, $refreshedTokens->accessToken);
        self::assertMatchesRegularExpression(self::OLD_REFRESH_TOKEN_PATTERN, $refreshedTokens->refreshToken);
        $storedGrant = $this->getStoredGrant($grantId);
        self::assertSame(hash('sha256', $refreshedTokens->refreshToken), $storedGrant->getRefreshTokenHash());
        self::assertNull($storedGrant->getAccessTokenHash());
        self::assertNull($storedGrant->getAccessTokenExpiresAt());
        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($accessToken->value)->getStatusCode());
    }

    public function testNewFormatAccessTokenWorks(): void
    {
        $grant = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID)->refreshToken
            |> $this->findGrantByRefreshToken(...);
        $accessToken = $this->getTokenUtil()->createToken(McpTokenKind::AccessToken, (string) $grant->getSelector());
        $this->stampGrant((int) $grant->getId(), [
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_HASH => $this->getTokenUtil()->createTokenHash($accessToken, UserFixtures::TOKEN_MANAGER_ID),
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => AnzuApp::date(self::IN_ONE_HOUR),
        ]);

        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($accessToken->value)->getStatusCode());
    }

    public function testOldAccessTokenAsksToRetryWithoutRedis(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $this->connectRedisToAClosedPort();

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_SERVICE_UNAVAILABLE, $response->getStatusCode());
        self::assertSame((string) McpOAuthResponseFactory::RETRY_AFTER_SECONDS, $response->headers->get('Retry-After'));
    }

    public function testPersonalAccessTokenOfTheOldFormat(): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);

        self::assertMatchesRegularExpression(self::OLD_PERSONAL_ACCESS_TOKEN_PATTERN, $result->token);
        $personalAccessToken = $this->getStoredToken((int) $result->personalAccessToken->getId());
        self::assertNull($personalAccessToken->getSelector());
        self::assertSame(hash('sha256', $result->token), $personalAccessToken->getTokenHash());
    }

    public function testLeakedOldAccessTokenRevokesTheConnection(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();

        $response = $this->reportLeakedToken($tokens->accessToken);

        self::assertSame(Response::HTTP_ACCEPTED, $response->getStatusCode());
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    public function testFailedReportOfALeakedTokenKeepsTheTokenOutOfTheLog(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $this->connectRedisToAClosedPort();

        $response = $this->reportLeakedToken($tokens->accessToken);

        self::assertSame(Response::HTTP_INTERNAL_SERVER_ERROR, $response->getStatusCode());
        $this->assertNotLogged(secret: $tokens->accessToken, expectedLevel: Level::Critical);
    }

    public function testFailedGithubReportKeepsTheTokenOutOfTheLog(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $this->connectRedisToAClosedPort();

        $response = $this->reportLeakedTokenFromGithub($tokens->accessToken);

        self::assertSame(Response::HTTP_INTERNAL_SERVER_ERROR, $response->getStatusCode());
        $this->assertNotLogged(secret: $tokens->accessToken, expectedLevel: Level::Critical);
    }

    public function testRegisteredClientGetsTheNewFormat(): void
    {
        $tokens = $this->runAuthorizationFlow(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            clientId: McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            redirectUri: McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
        );

        self::assertMatchesRegularExpression(self::NEW_ACCESS_TOKEN_PATTERN, $tokens->accessToken);
        self::assertMatchesRegularExpression(self::NEW_REFRESH_TOKEN_PATTERN, $tokens->refreshToken);
        self::assertNotNull($this->findGrantByRefreshToken($tokens->refreshToken)->getAccessTokenHash());
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($tokens->accessToken)->getStatusCode());
        $response = $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID)
            |> $this->requestToken(...);
        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $refreshedTokens = $this->createTokenResponse($response);
        self::assertSame($tokens->refreshToken, $refreshedTokens->refreshToken);
        self::assertMatchesRegularExpression(self::NEW_ACCESS_TOKEN_PATTERN, $refreshedTokens->accessToken);
    }

    protected static function createKernel(array $options = []): AnzuKernel
    {
        return parent::createKernel(['environment' => AnzuTestKernel::ENVIRONMENT_OLD_TOKEN_FORMAT] + $options);
    }

    private function reportLeakedToken(string $token): Response
    {
        self::$client->request(
            method: Request::METHOD_POST,
            uri: self::LEAKED_TOKENS_URI,
            server: ['CONTENT_TYPE' => 'application/json'],
            content: json_encode(['token' => $token], JSON_THROW_ON_ERROR),
        );

        return self::$client->getResponse();
    }

    private function reportLeakedTokenFromGithub(string $token): Response
    {
        $content = json_encode([['token' => $token]], JSON_THROW_ON_ERROR);
        $keyIdentifier = GithubSecretScanningMockClientCallback::KEY_IDENTIFIER;
        self::$client->request(
            method: Request::METHOD_POST,
            uri: self::GITHUB_LEAKED_TOKENS_URI,
            server: [
                'CONTENT_TYPE' => 'application/json',
                self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_KEY_IDENTIFIER) => $keyIdentifier,
                self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_SIGNATURE) => self::getContainer()
                    ->get(GithubSecretScanningMockClientCallback::class)
                    ->sign(content: $content, keyIdentifier: $keyIdentifier),
            ],
            content: $content,
        );

        return self::$client->getResponse();
    }

    private function getAccessTokenStore(): McpOAuthAccessTokenStore
    {
        return self::getContainer()->get(McpOAuthAccessTokenStore::class);
    }
}
