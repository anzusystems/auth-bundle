<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthUsedRefreshTokenDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthUsedRefreshTokenStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingMcpOAuthGrantNotifier;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthTokenControllerTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string TOKEN_PATTERN_FORMAT = '~^%s[0-9a-f]{64}$~';
    private const string ROTATED_LONG_AGO = '-2 minutes';
    private const int UNKNOWN_USER_ID = 999_999;

    public function testExchangeCode(): void
    {
        $consent = new McpOAuthConsentDto();
        $consent->readTools = [ExampleTool::READ];
        $consent->explicitReadTools = [ExampleTool::EXPLICIT_READ];
        $consent->writeTools = [ExampleTool::WRITE];
        $code = $this->startAuthorizationRequest()
            |> (fn (string $requestId): string => $this->approveRequest(requestId: $requestId, userId: UserFixtures::TOKEN_MANAGER_ID, consent: $consent))
            |> $this->completeAuthorization(...);

        $response = $this->createCodeExchangeFields($code) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertNoStore($response);
        $body = json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR);
        self::assertMatchesRegularExpression(sprintf(self::TOKEN_PATTERN_FORMAT, AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX), $body['access_token']);
        self::assertMatchesRegularExpression(sprintf(self::TOKEN_PATTERN_FORMAT, AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX), $body['refresh_token']);
        self::assertSame('Bearer', $body['token_type']);
        self::assertSame(3_600, $body['expires_in']);
        self::assertSame(AbstractMcpOAuthGrant::SCOPE, $body['scope']);

        $grant = $this->findGrantByRefreshToken($body['refresh_token']);
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $grant->getUser()->getId());
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $grant->getCreatedBy()->getId());
        self::assertSame(McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID, $grant->getClientId());
        self::assertSame(McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME, $grant->getClientName());
        self::assertSame(McpOAuthTestConfiguration::RESOURCE, $grant->getResource());
        self::assertSame([ExampleTool::READ], $grant->getReadTools());
        self::assertSame([ExampleTool::EXPLICIT_READ], $grant->getExplicitReadTools());
        self::assertSame([ExampleTool::WRITE], $grant->getWriteTools());
        self::assertNull($grant->getRevokedAt());
        self::assertEqualsWithDelta(AnzuApp::date('+90 days')->getTimestamp(), $grant->getExpiresAt()->getTimestamp(), 60);
        self::assertEqualsWithDelta(AnzuApp::date('+30 days')->getTimestamp(), $grant->getRefreshTokenExpiresAt()->getTimestamp(), 60);
        $this->assertNoAuditLogSent();
        $this->assertInfoLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_GRANT_CREATED, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grant->getId(),
            'readTools' => [ExampleTool::READ],
            'explicitReadTools' => [ExampleTool::EXPLICIT_READ],
            'writeTools' => [ExampleTool::WRITE],
        ]);
        $this->assertNotLogged(secret: $body['refresh_token'], expectedLevel: Level::Info);
        self::assertSame([$grant->getId()], self::getContainer()->get(RecordingMcpOAuthGrantNotifier::class)->createdGrantIds);
    }

    /**
     * @param array<string, string> $fields
     */
    #[DataProvider('invalidCodeExchangeDataProvider')]
    public function testInvalidCodeExchange(array $fields, string $expectedError): void
    {
        $code = $this->startAuthorizationRequest()
            |> (fn (string $requestId): string => $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID))
            |> $this->completeAuthorization(...);

        $response = array_filter(
            $fields + $this->createCodeExchangeFields($code),
            StringHelper::isNotEmpty(...),
        ) |> $this->requestToken(...);

        $this->assertTokenError($response, $expectedError);
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function invalidCodeExchangeDataProvider(): iterable
    {
        yield 'another redirect_uri' => [[McpOAuthParameters::REDIRECT_URI => 'http://localhost:43123/other'], McpOAuthException::ERROR_INVALID_GRANT];
        yield 'another client_id' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID], McpOAuthException::ERROR_INVALID_GRANT];
        yield 'wrong code_verifier' => [[McpOAuthParameters::CODE_VERIFIER => str_repeat('v', 43)], McpOAuthException::ERROR_INVALID_GRANT];
        yield 'unknown code' => [[McpOAuthParameters::CODE => McpOAuthTestConfiguration::UNKNOWN_SECRET], McpOAuthException::ERROR_INVALID_GRANT];
        yield 'without code' => [[McpOAuthParameters::CODE => ''], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'without client_id' => [[McpOAuthParameters::CLIENT_ID => ''], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'without redirect_uri' => [[McpOAuthParameters::REDIRECT_URI => ''], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'without code_verifier' => [[McpOAuthParameters::CODE_VERIFIER => ''], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'code_verifier of 42 characters' => [[McpOAuthParameters::CODE_VERIFIER => str_repeat('v', 42)], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'code_verifier with a forbidden character' => [[McpOAuthParameters::CODE_VERIFIER => str_repeat('v', 42) . '+'], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'another grant_type' => [[McpOAuthParameters::GRANT_TYPE => 'password'], McpOAuthException::ERROR_UNSUPPORTED_GRANT_TYPE];
        yield 'another resource' => [[McpOAuthParameters::RESOURCE => McpOAuthTestConfiguration::OTHER_RESOURCE], McpOAuthException::ERROR_INVALID_TARGET];
    }

    public function testCodeIsUsedOnce(): void
    {
        $code = $this->startAuthorizationRequest()
            |> (fn (string $requestId): string => $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID))
            |> $this->completeAuthorization(...);
        $this->createCodeExchangeFields($code) |> $this->requestToken(...);

        $this->assertTokenError($this->createCodeExchangeFields($code) |> $this->requestToken(...), McpOAuthException::ERROR_INVALID_GRANT);
    }

    public function testRequestOverTheRateLimitIsRefused(): void
    {
        $this->exhaustRateLimit();

        $response = $this->createCodeExchangeFields(McpOAuthTestConfiguration::UNKNOWN_SECRET) |> $this->requestToken(...);

        $this->assertTokenError(response: $response, expectedError: McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE, expectedStatusCode: Response::HTTP_TOO_MANY_REQUESTS);
        self::assertGreaterThan(0, (int) $response->headers->get('Retry-After'));

        self::$client->setServerParameter(self::CLIENT_IP_SERVER_PARAMETER, self::OTHER_CLIENT_IP);
        $this->assertTokenError($this->createCodeExchangeFields(McpOAuthTestConfiguration::UNKNOWN_SECRET) |> $this->requestToken(...), McpOAuthException::ERROR_INVALID_GRANT);
    }

    public function testCodeOfADisabledUserIsRefused(): void
    {
        $code = $this->startAuthorizationRequest()
            |> (fn (string $requestId): string => $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID))
            |> $this->completeAuthorization(...);
        $this->getUser(UserFixtures::TOKEN_MANAGER_ID)->setEnabled(false);
        $this->getEntityManager()->flush();

        $this->assertTokenError($this->createCodeExchangeFields($code) |> $this->requestToken(...), McpOAuthException::ERROR_INVALID_GRANT);
    }

    #[DataProvider('malformedRequestDataProvider')]
    public function testMalformedRequest(string $contentType, string $appendedContent): void
    {
        $code = $this->startAuthorizationRequest()
            |> (fn (string $requestId): string => $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID))
            |> $this->completeAuthorization(...);

        $response = $this->requestToken(fields: $this->createCodeExchangeFields($code), contentType: $contentType, appendedContent: $appendedContent);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_REQUEST);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function malformedRequestDataProvider(): iterable
    {
        yield 'JSON body' => ['application/json', ''];
        yield 'duplicated code' => [self::FORM_CONTENT_TYPE, sprintf('&%s=%s', McpOAuthParameters::CODE, McpOAuthTestConfiguration::UNKNOWN_SECRET)];
    }

    public function testRefresh(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        $lastUsedAt = new DateTimeImmutable('-1 day');
        $this->stampGrant((int) $grant->getId(), [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => $lastUsedAt]);

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertNoStore($response);
        $refreshed = $this->createTokenResponse($response);
        self::assertNotSame($tokens->accessToken, $refreshed->accessToken);
        self::assertNotSame($tokens->refreshToken, $refreshed->refreshToken);
        $rotatedGrant = $this->findGrantByRefreshToken($refreshed->refreshToken);
        self::assertSame($grant->getId(), $rotatedGrant->getId());
        self::assertSame(AbstractMcpOAuthGrant::hashToken($tokens->refreshToken), $rotatedGrant->getPreviousRefreshTokenHash());
        self::assertGreaterThan($lastUsedAt, $rotatedGrant->getLastUsedAt());
        self::assertNull($rotatedGrant->getRevokedAt());
        $this->assertNoAuditLogSent();
    }

    public function testRefreshTokenExpiresWithTheGrant(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $expiresAt = new DateTimeImmutable('+10 days');
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => $expiresAt]);

        $refreshed = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);

        self::assertSame(
            $expiresAt->getTimestamp(),
            $this->findGrantByRefreshToken($refreshed->refreshToken)->getRefreshTokenExpiresAt()->getTimestamp(),
        );
    }

    public function testReuseWithinTheGraceKeepsTheGrant(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNull($this->getStoredGrant($grantId)->getRevokedAt());
        $this->assertInfoLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_REUSED_IN_GRACE, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
        ]);
    }

    public function testReuseAfterTheGraceRevokesTheGrant(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => new DateTimeImmutable(self::ROTATED_LONG_AGO)]);
        $rotatedAt = $this->getStoredGrant($grantId)->getRefreshTokenRotatedAt();

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        $revokedAt = $this->getStoredGrant($grantId)->getRevokedAt();
        self::assertNotNull($revokedAt);
        $this->assertWarningLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_GRANT_REVOKED_ON_REUSE, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
            'rotatedAt' => $rotatedAt->format(DATE_ATOM),
        ]);
        $this->assertNotLogged(secret: $tokens->refreshToken, expectedLevel: Level::Warning);

        $stampedRevokedAt = new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO);
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => $stampedRevokedAt]);
        $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        self::assertEqualsWithDelta(
            $stampedRevokedAt->getTimestamp(),
            $this->getStoredGrant($grantId)->getRevokedAt()?->getTimestamp(),
            60,
        );
    }

    public function testReuseOfAnOlderTokenRevokesTheGrant(): void
    {
        $first = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($first->refreshToken)->getId();
        $second = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        $this->createRefreshFields($second->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        $this->stampUsedRefreshTokenRotatedAt($first->refreshToken, $grantId);

        $response = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    /**
     * @param array<string, DateTimeImmutable|int|string> $columns
     */
    #[DataProvider('invalidRefreshDataProvider')]
    public function testInvalidRefresh(array $columns, ?string $clientId = null, bool $disableUser = false, bool $unknownToken = false): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        if (false === empty($columns)) {
            $this->stampGrant($grantId, $columns);
        }
        if ($disableUser) {
            $this->getUser(UserFixtures::TOKEN_MANAGER_ID)->setEnabled(false);
            $this->getEntityManager()->flush();
        }
        $fields = $this->createRefreshFields($unknownToken ? AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX . McpOAuthTestConfiguration::UNKNOWN_SECRET : $tokens->refreshToken);
        if (is_string($clientId)) {
            $fields[McpOAuthParameters::CLIENT_ID] = $clientId;
        }

        $response = $this->requestToken($fields);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertSame(
            AbstractMcpOAuthGrant::hashToken($tokens->refreshToken),
            $this->getStoredGrant($grantId)->getRefreshTokenHash(),
        );
    }

    /**
     * @return iterable<string, array{0: array<string, DateTimeImmutable|int|string>, 1?: string|null, 2?: bool, 3?: bool}>
     */
    public static function invalidRefreshDataProvider(): iterable
    {
        yield 'another client_id' => [[], McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID];
        yield 'revoked grant' => [[McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'expired grant' => [[McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'expired refresh token' => [[McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'disabled user' => [[], null, true];
        yield 'unknown refresh token' => [[], null, false, true];
        yield 'grant of another resource' => [[McpOAuthTestConfiguration::GRANT_COLUMN_RESOURCE => McpOAuthTestConfiguration::OTHER_RESOURCE]];
    }

    public function testRefreshWithoutRefreshTokenIsInvalidRequest(): void
    {
        $response = array_filter($this->createRefreshFields(''), StringHelper::isNotEmpty(...)) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_REQUEST);
    }

    public function testOldAndNewAccessTokensWorkAfterARefresh(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $refreshed = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);

        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($tokens->accessToken)->getStatusCode());
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($refreshed->accessToken)->getStatusCode());
    }

    public function testUnavailableRedisAsksTheClientToRetry(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $this->connectRedisToAClosedPort();

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError(response: $response, expectedError: McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE, expectedStatusCode: Response::HTTP_SERVICE_UNAVAILABLE);
        self::assertSame((string) McpOAuthResponseFactory::RETRY_AFTER_SECONDS, $response->headers->get('Retry-After'));
        self::assertSame(AbstractMcpOAuthGrant::hashToken($tokens->refreshToken), $this->getStoredGrant($grantId)->getRefreshTokenHash());
    }

    public function testUnexpectedErrorIsLoggedWithoutSecrets(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_USER_ID => self::UNKNOWN_USER_ID]);

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError(response: $response, expectedError: McpOAuthException::ERROR_SERVER_ERROR, expectedStatusCode: Response::HTTP_INTERNAL_SERVER_ERROR);
        $this->assertNotLogged($tokens->refreshToken);
    }

    private function stampUsedRefreshTokenRotatedAt(string $refreshToken, int $grantId): void
    {
        $key = McpOAuthUsedRefreshTokenStore::KEY_PREFIX . AbstractMcpOAuthGrant::hashToken($refreshToken);
        $redis = $this->getMcpOAuthRedis();
        self::assertIsString($redis->get($key));
        $usedRefreshToken = new McpOAuthUsedRefreshTokenDto(grantId: $grantId, rotatedAt: new DateTimeImmutable(self::ROTATED_LONG_AGO));
        $redis->set(key: $key, value: self::getContainer()->get(Serializer::class)->serialize($usedRefreshToken), options: ['keepttl']);
    }

    private function assertTokenError(Response $response, string $expectedError, int $expectedStatusCode = Response::HTTP_BAD_REQUEST): void
    {
        self::assertSame($expectedStatusCode, $response->getStatusCode());
        $this->assertNoStore($response);
        $body = json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR);
        self::assertSame($expectedError, $body['error']);
        self::assertIsString($body['error_description']);
    }

    private function assertNoStore(Response $response): void
    {
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
    }
}
