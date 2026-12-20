<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthTokenResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthUsedRefreshTokenDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthUsedRefreshTokenStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingMcpOAuthGrantNotifier;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthTokenControllerTest extends AbstractControllerTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string TOKEN_PATTERN_FORMAT = '~^%s([0-9a-f]{16})_[0-9a-f]{64}\z~';
    private const string TOKEN_URI_OF_ANOTHER_HOST = 'https://localhost' . McpOAuthTestConfiguration::TOKEN_PATH;
    private const string ROTATED_LONG_AGO = '-2 minutes';
    private const string ROTATED_WITHIN_THE_GRACE = '-10 seconds';
    private const int UNKNOWN_USER_ID = 999_999;
    private const string TOKEN_VALID = 'valid';
    private const string TOKEN_UNKNOWN_LEGACY = 'unknownLegacy';
    private const string TOKEN_UPPER_CASE = 'upperCase';
    private const string TOKEN_UNKNOWN_SELECTOR = 'unknownSelector';
    private const string TOKEN_OTHER_SECRET = 'otherSecret';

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
        $accessTokenSelector = $this->assertNewTokenFormat(AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX, $body['access_token']);
        self::assertSame($accessTokenSelector, $this->assertNewTokenFormat(AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX, $body['refresh_token']));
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
        self::assertSame($accessTokenSelector, $grant->getSelector());
        self::assertSame(
            $this->createTokenHash(plainToken: $body['access_token'], kind: McpTokenKind::AccessToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $grant->getAccessTokenHash(),
        );
        self::assertSame(
            $this->createTokenHash(plainToken: $body['refresh_token'], kind: McpTokenKind::RefreshToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $grant->getRefreshTokenHash(),
        );
        self::assertEqualsWithDelta(AnzuApp::date('+1 hour')->getTimestamp(), $grant->getAccessTokenExpiresAt()?->getTimestamp(), 60);
        self::assertEqualsWithDelta(AnzuApp::date('+90 days')->getTimestamp(), $grant->getExpiresAt()->getTimestamp(), 60);
        self::assertEqualsWithDelta(AnzuApp::date('+30 days')->getTimestamp(), $grant->getRefreshTokenExpiresAt()->getTimestamp(), 60);
        self::assertNull(
            self::getContainer()->get(McpOAuthAccessTokenStore::class)->findGrantIdByTokenHash(hash('sha256', $body['access_token'])),
        );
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
        self::assertSame(
            [[ApiLogConnectionOperation::Created->value, null, $this->createCredentialRecord($grant->getMcpConnection()), UserFixtures::TOKEN_MANAGER_ID]],
            $this->getConnectionRecords(),
        );
        self::assertTrue($grant->getRedirectUriLoopback());
    }

    #[DataProvider('redirectUriKindDataProvider')]
    public function testExchangeCodeStoresTheRedirectUriKind(string $clientId, string $redirectUri, bool $expectedLoopback): void
    {
        $tokens = $this->runAuthorizationFlow(userId: UserFixtures::TOKEN_MANAGER_ID, clientId: $clientId, redirectUri: $redirectUri);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();

        self::assertSame($expectedLoopback, $this->getStoredGrant($grantId)->getRedirectUriLoopback());

        $response = $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: $clientId) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame($expectedLoopback, $this->getStoredGrant($grantId)->getRedirectUriLoopback());
    }

    /**
     * @return iterable<string, array{clientId: string, redirectUri: string, expectedLoopback: bool}>
     */
    public static function redirectUriKindDataProvider(): iterable
    {
        yield 'localhost' => [
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'redirectUri' => McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI,
            'expectedLoopback' => true,
        ];
        yield 'loopback IP' => [
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'redirectUri' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_IP_REDIRECT_URI,
            'expectedLoopback' => true,
        ];
        yield 'IPv6 loopback' => [
            'clientId' => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
            'redirectUri' => McpOAuthClientMetadataMockClientCallback::IPV6_LOOPBACK_REDIRECT_URI,
            'expectedLoopback' => true,
        ];
        yield 'web' => [
            'clientId' => McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID,
            'redirectUri' => McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
            'expectedLoopback' => false,
        ];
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

    #[DataProvider('malformedCodeDataProvider')]
    public function testMalformedCodeIsRefused(string $code): void
    {
        $this->connectRedisToAClosedPort();

        $response = $this->createCodeExchangeFields($code) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedCodeDataProvider(): iterable
    {
        yield '63 hex characters' => [str_repeat('a', 63)];
        yield '64 upper-case hex characters' => [str_repeat('A', 64)];
        yield '64 hex characters and a line feed' => [str_repeat('a', 64) . "\n"];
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
        self::assertSame($grant->getSelector(), $rotatedGrant->getSelector());
        self::assertSame(
            $this->createTokenHash(plainToken: $tokens->refreshToken, kind: McpTokenKind::RefreshToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $rotatedGrant->getPreviousRefreshTokenHash(),
        );
        self::assertSame(
            $this->createTokenHash(plainToken: $refreshed->accessToken, kind: McpTokenKind::AccessToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $rotatedGrant->getAccessTokenHash(),
        );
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

    public function testLegacyRefreshTokenIsExchangedForTheNewFormat(): void
    {
        $grantId = (int) $this->findGrantByRefreshToken($this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID)->refreshToken)->getId();
        $legacyTokens = $this->createLegacyTokens($grantId);
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_SELECTOR => null]);

        $response = $this->createRefreshFields($legacyTokens->refreshToken) |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $refreshed = $this->createTokenResponse($response);
        $selector = $this->assertNewTokenFormat(AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX, $refreshed->refreshToken);
        self::assertSame($selector, $this->assertNewTokenFormat(AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX, $refreshed->accessToken));
        $grant = $this->getStoredGrant($grantId);
        self::assertSame($selector, $grant->getSelector());
        self::assertSame(hash('sha256', $legacyTokens->refreshToken), $grant->getPreviousRefreshTokenHash());
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($refreshed->accessToken)->getStatusCode());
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
        self::assertSame([], $this->getSentAuthFailureRecords());
        self::assertSame([], $this->getConnectionRecords());
    }

    #[DataProvider('reusedTokenFormatDataProvider')]
    public function testReuseAfterTheGraceRevokesTheGrant(bool $isLegacy): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        if ($isLegacy) {
            $tokens = $this->createLegacyTokens($grantId);
        }
        $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => new DateTimeImmutable(self::ROTATED_LONG_AGO)]);
        $storedGrant = $this->getStoredGrant($grantId);
        $rotatedAt = $storedGrant->getRefreshTokenRotatedAt();
        $lastUsedAt = $storedGrant->getLastUsedAt();

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        $revokedAt = $this->getStoredGrant($grantId)->getRevokedAt();
        self::assertNotNull($revokedAt);
        $this->assertWarningLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_GRANT_REVOKED_ON_REUSE, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
            'rotatedAt' => $rotatedAt->format(DATE_ATOM),
            'lastUsedAt' => $lastUsedAt->format(DATE_ATOM),
        ]);
        $this->assertNotLogged(secret: $tokens->refreshToken, expectedLevel: Level::Warning);
        $connection = $this->getStoredGrant($grantId)->getMcpConnection();
        self::assertSame(
            [[ApiLogConnectionOperation::ReuseRevoked->value, null, $this->createCredentialRecord($connection), UserFixtures::TOKEN_MANAGER_ID]],
            $this->getConnectionRecords(),
        );
        $alert = $this->findAlert($connection);
        self::assertSame(TestRevocationRule::CODE, $alert->getRule());
        self::assertSame(ApiAlertStatus::Resolved, $alert->getStatus());
        self::assertSame(ApiAlertResolution::AutoDisconnected, $alert->getResolution());
        self::assertNotNull($alert->getOwnerNotifiedAt());
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $alert->getCreatedBy()->getId());
        $notifier = $this->getAlertNotifier();
        self::assertSame([$alert->getId()], $notifier->escalatedAlertIds);
        self::assertSame([$alert->getId()], $notifier->connectionRevokedAlertIds);
        self::assertSame([], $notifier->ownerWarningAlertIds);

        $stampedRevokedAt = new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO);
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => $stampedRevokedAt]);
        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertEqualsWithDelta(
            $stampedRevokedAt->getTimestamp(),
            $this->getStoredGrant($grantId)->getRevokedAt()?->getTimestamp(),
            60,
        );
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => McpTokenFailureReason::Revoked->value,
            'tokenKind' => McpTokenKind::RefreshToken->value,
            'credentialType' => McpAuthMethod::OAuth->value,
            'credentialId' => $grantId,
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
        ]);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function reusedTokenFormatDataProvider(): iterable
    {
        yield 'new format' => [false];
        yield 'old format' => [true];
    }

    public function testReuseOfAnOlderTokenRevokesTheGrant(): void
    {
        $first = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($first->refreshToken)->getId();
        $second = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        $this->createRefreshFields($second->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        $this->stampUsedRefreshTokenRotatedAt(refreshToken: $first->refreshToken, grantId: $grantId, rotatedAt: new DateTimeImmutable(self::ROTATED_LONG_AGO));

        $response = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    #[DataProvider('reuseWithinTheGraceDataProvider')]
    public function testReuseWithinTheGraceAfterTheNewAccessTokenWasUsedRevokesTheGrant(bool $isOlderToken): void
    {
        $first = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($first->refreshToken)->getId();
        $rotatedAt = new DateTimeImmutable(self::ROTATED_WITHIN_THE_GRACE);
        $latest = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        if ($isOlderToken) {
            $latest = $this->createRefreshFields($latest->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
            $this->stampUsedRefreshTokenRotatedAt(refreshToken: $first->refreshToken, grantId: $grantId, rotatedAt: $rotatedAt);
        }
        $this->stampGrant($grantId, [
            McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => $rotatedAt,
            McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => $rotatedAt->modify('-1 second'),
        ]);
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($latest->accessToken)->getStatusCode());
        $lastUsedAt = $this->getStoredGrant($grantId)->getLastUsedAt();
        self::assertGreaterThan($rotatedAt->getTimestamp(), $lastUsedAt->getTimestamp());

        $response = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
        $this->assertWarningLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_GRANT_REVOKED_ON_REUSE, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
            'rotatedAt' => $rotatedAt->format(DATE_ATOM),
            'lastUsedAt' => $lastUsedAt->format(DATE_ATOM),
        ]);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function reuseWithinTheGraceDataProvider(): iterable
    {
        yield 'previous refresh token' => [false];
        yield 'refresh token of the rotated list' => [true];
    }

    public function testReuseAfterAUseInTheSecondOfTheRotationRevokesTheGrant(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $refreshed = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($refreshed->accessToken)->getStatusCode());
        $grant = $this->getStoredGrant($grantId);
        self::assertSame($grant->getRefreshTokenRotatedAt()->getTimestamp(), $grant->getLastUsedAt()->getTimestamp());

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    public function testReuseWithinTheGraceAfterASecondRotationInTheSameSecondRevokesTheGrant(): void
    {
        $first = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($first->refreshToken)->getId();
        $second = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);
        $this->createRefreshFields($second->refreshToken) |> $this->requestToken(...);

        $response = $this->createRefreshFields($first->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    public function testUseVerifiedBeforeARotationIsNotWrittenAfterIt(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $grantVerifiedBeforeTheRotation = clone $this->getStoredGrant($grantId);
        $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);
        $lastUsedAt = $this->getStoredGrant($grantId)->getLastUsedAt();

        self::getContainer()->get(McpOAuthGrantManager::class)->updateLastUsedAt($grantVerifiedBeforeTheRotation, AnzuApp::date());

        self::assertEquals($lastUsedAt, $this->getStoredGrant($grantId)->getLastUsedAt());
    }

    /**
     * @param array<string, DateTimeImmutable|int|string> $columns
     */
    #[DataProvider('invalidRefreshDataProvider')]
    public function testInvalidRefresh(
        McpTokenFailureReason $expectedReason,
        bool $isGrantLogged,
        array $columns = [],
        ?string $clientId = null,
        bool $disableUser = false,
        string $token = self::TOKEN_VALID,
    ): void {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        $grantId = (int) $grant->getId();
        if (false === empty($columns)) {
            $this->stampGrant($grantId, $columns);
        }
        if ($disableUser) {
            $this->getUser(UserFixtures::TOKEN_MANAGER_ID)->setEnabled(false);
            $this->getEntityManager()->flush();
        }
        $refreshToken = $this->createRefreshTokenVariant(token: $token, refreshToken: $tokens->refreshToken, selector: (string) $grant->getSelector());
        $fields = $this->createRefreshFields($refreshToken);
        if (is_string($clientId)) {
            $fields[McpOAuthParameters::CLIENT_ID] = $clientId;
        }

        $response = $this->requestToken($fields);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        $storedGrant = $this->getStoredGrant($grantId);
        self::assertSame(
            $this->createTokenHash(plainToken: $tokens->refreshToken, kind: McpTokenKind::RefreshToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $storedGrant->getRefreshTokenHash(),
        );
        self::assertSame(isset($columns[McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT]), $storedGrant->isRevoked());
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => $expectedReason->value,
            'tokenKind' => McpTokenKind::RefreshToken->value,
            'credentialType' => $isGrantLogged ? McpAuthMethod::OAuth->value : null,
            'credentialId' => $isGrantLogged ? $grantId : null,
            'userId' => $isGrantLogged ? $storedGrant->getUser()->getId() : null,
            'clientId' => $isGrantLogged ? McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID : null,
        ]);
        $this->assertNotLogged(secret: $refreshToken, expectedLevel: Level::Info);
        self::assertSame(
            [$this->createAuthFailureRecord(
                reason: $expectedReason,
                kind: McpTokenKind::RefreshToken,
                connection: $isGrantLogged ? $storedGrant->getMcpConnection() : null,
                userId: $isGrantLogged ? $storedGrant->getUser()->getId() : null,
            )],
            $this->getSentAuthFailureRecords(),
        );
    }

    public function testInvalidRefreshIsRecordedWithinTheConnectionLimit(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        $refreshToken = $this->createRefreshTokenVariant(token: self::TOKEN_OTHER_SECRET, refreshToken: $tokens->refreshToken, selector: (string) $grant->getSelector());

        $recorded = 0;
        for ($request = 0; $request <= McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT; ++$request) {
            $this->assertTokenError($this->createRefreshFields($refreshToken) |> $this->requestToken(...), McpOAuthException::ERROR_INVALID_GRANT);
            $this->assertLoggedMessageCount(expectedCount: 1, level: Level::Info, message: McpTokenFailure::LOG_MESSAGE);
            $recorded += count($this->getSentAuthFailureRecords());
        }

        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $recorded);
    }

    /**
     * @return iterable<string, array{0: McpTokenFailureReason, 1: bool, 2?: array<string, DateTimeImmutable|int|string>, 3?: string|null, 4?: bool, 5?: string}>
     */
    public static function invalidRefreshDataProvider(): iterable
    {
        yield 'another client_id' => [McpTokenFailureReason::ClientMismatch, true, [], McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID];
        yield 'revoked grant' => [McpTokenFailureReason::Revoked, true, [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'expired grant' => [McpTokenFailureReason::Expired, true, [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'expired refresh token' => [McpTokenFailureReason::Expired, true, [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'disabled user' => [McpTokenFailureReason::UserDisabled, true, [], null, true];
        yield 'grant of another resource' => [McpTokenFailureReason::ResourceMismatch, true, [McpOAuthTestConfiguration::GRANT_COLUMN_RESOURCE => McpOAuthTestConfiguration::OTHER_RESOURCE]];
        yield 'unknown refresh token of the old format' => [McpTokenFailureReason::UnknownToken, false, [], null, false, self::TOKEN_UNKNOWN_LEGACY];
        yield 'upper-case token' => [McpTokenFailureReason::MalformedToken, false, [], null, false, self::TOKEN_UPPER_CASE];
        yield 'unknown selector' => [McpTokenFailureReason::UnknownToken, false, [], null, false, self::TOKEN_UNKNOWN_SELECTOR];
        yield 'known selector with another secret' => [McpTokenFailureReason::InvalidSecret, true, [], null, false, self::TOKEN_OTHER_SECRET];
        yield 'grant moved to another user' => [McpTokenFailureReason::InvalidSecret, true, [McpOAuthTestConfiguration::GRANT_COLUMN_USER_ID => UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID]];
    }

    public function testRefreshWithoutRefreshTokenIsInvalidRequest(): void
    {
        $response = array_filter($this->createRefreshFields(''), StringHelper::isNotEmpty(...)) |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_REQUEST);
    }

    public function testOnlyTheLatestAccessTokenWorks(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $refreshed = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...) |> $this->createTokenResponse(...);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($tokens->accessToken)->getStatusCode());
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => McpTokenFailureReason::InvalidSecret->value,
            'tokenKind' => McpTokenKind::AccessToken->value,
            'credentialType' => McpAuthMethod::OAuth->value,
            'credentialId' => $grantId,
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
        ]);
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
        self::assertSame(
            $this->createTokenHash(plainToken: $tokens->refreshToken, kind: McpTokenKind::RefreshToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $this->getStoredGrant($grantId)->getRefreshTokenHash(),
        );
    }

    public function testRequestToAnotherHostIsLoggedWithoutSecrets(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);

        self::$client->request(
            method: Request::METHOD_POST,
            uri: self::TOKEN_URI_OF_ANOTHER_HOST,
            server: ['CONTENT_TYPE' => self::FORM_CONTENT_TYPE],
            content: $this->createRefreshFields($tokens->refreshToken) |> http_build_query(...),
        );

        self::assertSame(Response::HTTP_NOT_FOUND, self::$client->getResponse()->getStatusCode());
        $this->assertNotLogged($tokens->refreshToken);
    }

    public function testUnexpectedErrorIsLoggedWithoutSecrets(): void
    {
        $grantId = (int) $this->findGrantByRefreshToken($this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID)->refreshToken)->getId();
        $tokens = $this->createLegacyTokens($grantId);
        // MySQL refuses a grant of an unknown user, and only such a grant breaks the refresh unexpectedly.
        $this->getEntityManager()->getConnection()->executeStatement('SET FOREIGN_KEY_CHECKS = 0');
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_USER_ID => self::UNKNOWN_USER_ID]);
        $this->getEntityManager()->getConnection()->executeStatement('SET FOREIGN_KEY_CHECKS = 1');

        $response = $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);

        $this->assertTokenError(response: $response, expectedError: McpOAuthException::ERROR_SERVER_ERROR, expectedStatusCode: Response::HTTP_INTERNAL_SERVER_ERROR);
        $this->assertNotLogged($tokens->refreshToken);
    }

    #[DataProvider('registeredClientRefreshDataProvider')]
    public function testRegisteredClientKeepsItsRefreshToken(?string $grantExpiresIn): void
    {
        $tokens = $this->runRegisteredClientFlow();
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $columns = [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable('+1 day')];
        if (is_string($grantExpiresIn)) {
            $columns[McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT] = new DateTimeImmutable($grantExpiresIn);
        }
        $this->stampGrant($grantId, $columns);
        $grant = $this->getStoredGrant($grantId);
        $expectedRefreshTokenExpiresAt = is_string($grantExpiresIn) ? $grant->getExpiresAt() : AnzuApp::date('+30 days');

        $response = $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID)
            |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertNoStore($response);
        $refreshed = $this->createTokenResponse($response);
        self::assertSame($tokens->refreshToken, $refreshed->refreshToken);
        self::assertNotSame($tokens->accessToken, $refreshed->accessToken);
        self::assertSame($grant->getSelector(), $this->assertNewTokenFormat(AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX, $refreshed->accessToken));
        $extendedGrant = $this->getStoredGrant($grantId);
        self::assertSame($grant->getRefreshTokenHash(), $extendedGrant->getRefreshTokenHash());
        self::assertNull($extendedGrant->getPreviousRefreshTokenHash());
        self::assertSame($grant->getRefreshTokenRotatedAt()->getTimestamp(), $extendedGrant->getRefreshTokenRotatedAt()->getTimestamp());
        self::assertEqualsWithDelta(
            $expectedRefreshTokenExpiresAt->getTimestamp(),
            $extendedGrant->getRefreshTokenExpiresAt()->getTimestamp(),
            60,
        );
        self::assertSame(
            $this->createTokenHash(plainToken: $refreshed->accessToken, kind: McpTokenKind::AccessToken, userId: UserFixtures::TOKEN_MANAGER_ID),
            $extendedGrant->getAccessTokenHash(),
        );
        self::assertSame(Response::HTTP_OK, $this->requestMcpEndpoint($refreshed->accessToken)->getStatusCode());
    }

    /**
     * @return iterable<string, array{string|null}>
     */
    public static function registeredClientRefreshDataProvider(): iterable
    {
        yield 'by the refresh token lifetime' => [null];
        yield 'up to the end of the grant' => ['+10 days'];
    }

    public function testRegisteredClientRefreshTokenOfTheOldFormatIsRefused(): void
    {
        $grantId = (int) $this->findGrantByRefreshToken($this->runRegisteredClientFlow()->refreshToken)->getId();
        $legacyTokens = $this->createLegacyTokens($grantId);

        $response = $this->createRefreshFields(refreshToken: $legacyTokens->refreshToken, clientId: McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID)
            |> $this->requestToken(...);

        $this->assertTokenError($response, McpOAuthException::ERROR_INVALID_GRANT);
        self::assertNull($this->getStoredGrant($grantId)->getRevokedAt());
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => McpTokenFailureReason::LegacyTokenRejected->value,
            'tokenKind' => McpTokenKind::RefreshToken->value,
            'credentialType' => McpAuthMethod::OAuth->value,
            'credentialId' => $grantId,
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
        ]);
    }

    public function testRegisteredClientRefreshesWithoutRedis(): void
    {
        $tokens = $this->runRegisteredClientFlow();
        $this->connectRedisToAClosedPort();

        $response = $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID)
            |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame($tokens->refreshToken, $this->createTokenResponse($response)->refreshToken);
    }

    #[DataProvider('registeredClientRefreshLogDataProvider')]
    public function testRegisteredClientRefreshIsLogged(string $accessTokenExpiresIn, bool $isWarningLogged): void
    {
        $tokens = $this->runRegisteredClientFlow();
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => new DateTimeImmutable($accessTokenExpiresIn)]);
        $accessTokenExpiresAt = $this->getStoredGrant($grantId)->getAccessTokenExpiresAt();

        $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID)
            |> $this->requestToken(...);

        $expectedContext = [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            'grantId' => $grantId,
            'ip' => self::CLIENT_IP,
            'accessTokenExpiresAt' => $accessTokenExpiresAt?->format(DATE_ATOM),
        ];
        $this->assertInfoLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_REFRESHED_WITHOUT_ROTATION, $expectedContext);
        if ($isWarningLogged) {
            $this->assertWarningLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_EARLY_REFRESH_WITHOUT_ROTATION, $expectedContext);

            return;
        }
        self::assertFalse($this->getLogHandler()->hasWarning(McpOAuthTokenFacade::LOG_MESSAGE_EARLY_REFRESH_WITHOUT_ROTATION));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function registeredClientRefreshLogDataProvider(): iterable
    {
        yield 'in the second half of the access token lifetime' => ['+10 minutes', false];
        yield 'in the first half of the access token lifetime' => ['+50 minutes', true];
    }

    #[DataProvider('registeredClientRotationDataProvider')]
    public function testRegisteredClientRotatesAsConfigured(string $clientId, string $redirectUri, bool $isRotating): void
    {
        $tokens = $this->runRegisteredClientFlow(clientId: $clientId, redirectUri: $redirectUri);

        $response = $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: $clientId)
            |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $refreshed = $this->createTokenResponse($response);
        self::assertSame($isRotating, StringHelper::isNotSame($tokens->refreshToken, $refreshed->refreshToken));
        self::assertSame($isRotating, is_string($this->findGrantByRefreshToken($refreshed->refreshToken)->getPreviousRefreshTokenHash()));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function registeredClientRotationDataProvider(): iterable
    {
        yield 'rotate_refresh_token: false' => [
            McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
            false,
        ];
        yield 'rotate_refresh_token: true' => [
            McpOAuthTestConfiguration::REGISTRATION_ROTATING_CLIENT_ID,
            McpOAuthTestConfiguration::REGISTRATION_ROTATING_REDIRECT_URI,
            true,
        ];
    }

    /**
     * @return list<array{mixed, mixed, mixed, mixed}>
     */
    private function getConnectionRecords(): array
    {
        return array_map(
            static fn (array $record): array => [
                $record[ApiLog::FIELD_OPERATION],
                $record[ApiLog::FIELD_PARAMS],
                $record[ApiLog::FIELD_CREDENTIAL],
                $record[ApiLog::FIELD_USER_ID],
            ],
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
        );
    }

    private function runRegisteredClientFlow(
        string $clientId = McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
        string $redirectUri = McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
    ): McpOAuthTokenResponseDto {
        return $this->runAuthorizationFlow(userId: UserFixtures::TOKEN_MANAGER_ID, clientId: $clientId, redirectUri: $redirectUri);
    }

    private function createRefreshTokenVariant(string $token, string $refreshToken, string $selector): string
    {
        $secret = substr($refreshToken, -64);

        return match ($token) {
            self::TOKEN_UNKNOWN_LEGACY => AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX . McpOAuthTestConfiguration::UNKNOWN_SECRET,
            self::TOKEN_UPPER_CASE => AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX . (substr($refreshToken, strlen(AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX)) |> strtoupper(...)),
            self::TOKEN_UNKNOWN_SELECTOR => sprintf('%s%s_%s', AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX, McpOAuthTestConfiguration::UNKNOWN_SELECTOR, $secret),
            self::TOKEN_OTHER_SECRET => sprintf('%s%s_%s', AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX, $selector, McpOAuthTestConfiguration::UNKNOWN_SECRET),
            default => $refreshToken,
        };
    }

    private function stampUsedRefreshTokenRotatedAt(string $refreshToken, int $grantId, DateTimeImmutable $rotatedAt): void
    {
        $key = McpOAuthUsedRefreshTokenStore::KEY_PREFIX
            . $this->createTokenHash(plainToken: $refreshToken, kind: McpTokenKind::RefreshToken, userId: UserFixtures::TOKEN_MANAGER_ID);
        $redis = $this->getMcpOAuthRedis();
        self::assertIsString($redis->get($key));
        $usedRefreshToken = new McpOAuthUsedRefreshTokenDto(grantId: $grantId, rotatedAt: $rotatedAt);
        $redis->set(key: $key, value: self::getContainer()->get(Serializer::class)->serialize($usedRefreshToken), options: ['keepttl']);
    }

    private function assertNewTokenFormat(string $prefix, string $token): string
    {
        self::assertMatchesRegularExpression(sprintf(self::TOKEN_PATTERN_FORMAT, $prefix), $token);
        preg_match(pattern: sprintf(self::TOKEN_PATTERN_FORMAT, $prefix), subject: $token, matches: $matches);

        return $matches[1];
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
