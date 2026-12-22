<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\GithubSecretScanningKeyDto;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\GithubSecretScanningKeysRecordDto;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\McpLeakedTokenReport;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\GithubSecretScanningKeyResolver;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestLeakRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\GithubSecretScanningMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use LogicException;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\HttpFoundation\Response;

final class McpLeakedTokenControllerTest extends AbstractControllerTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string INVALID_REQUEST_BODY = '{"error":"invalid_request"}';
    private const string SOURCE = 'example-paste';
    private const string URL = 'https://paste.example.com/1';
    private const string LEGACY_TOKEN = AbstractPersonalAccessToken::TOKEN_PREFIX . 'example_sys_api_token';
    private const string FOREIGN_TOKEN = 'ghp_exampleForeignToken';
    private const string TOKEN_PAT = 'personalAccessToken';
    private const string TOKEN_PAT_LEGACY = 'personalAccessTokenLegacy';
    private const string TOKEN_PAT_DISABLED = 'personalAccessTokenOfADisabledUser';
    private const string TOKEN_ACCESS = 'accessToken';
    private const string TOKEN_ACCESS_EXPIRED = 'accessTokenExpired';
    private const string TOKEN_REFRESH = 'refreshToken';
    private const string TOKEN_REFRESH_LEGACY = 'refreshTokenLegacy';
    private const string IGNORED_UNKNOWN_SELECTOR = 'unknownSelector';
    private const string IGNORED_WRONG_SECRET = 'wrongSecret';
    private const string IGNORED_WRONG_GRANT_SECRET = 'wrongGrantSecret';
    private const string IGNORED_PREVIOUS_REFRESH = 'previousRefreshToken';
    private const string IGNORED_FOREIGN = 'foreign';
    private const string IGNORED_REVOKED = 'revoked';
    private const string IGNORED_EXPIRED = 'expired';
    private const string IGNORED_REVOKED_GRANT = 'revokedGrant';
    private const string IGNORED_ACCESS_LEGACY = 'accessTokenLegacy';
    private const array IGNORED_OF_A_GRANT = [
        self::IGNORED_WRONG_GRANT_SECRET,
        self::IGNORED_PREVIOUS_REFRESH,
        self::IGNORED_REVOKED_GRANT,
        self::IGNORED_ACCESS_LEGACY,
    ];
    private const string ROTATED_LONG_AGO = '-6 minutes';
    private const string TEXT_PLAIN = 'plain';
    private const string TEXT_ENCODED = 'encoded';
    private const string TEXT_ENCODED_UPPER_CASE = 'encodedUpperCase';
    private const string TEXT_AFTER_AN_ESCAPE = 'afterAnEscape';
    private const string TEXT_PARTLY_ENCODED_AFTER_AN_ESCAPE = 'partlyEncodedAfterAnEscape';

    #[DataProvider('currentTokenDataProvider')]
    public function testReportRevokesTheCurrentToken(string $tokenSetup, McpTokenKind $expectedKind, int $ownerId): void
    {
        [$token, $connection] = $this->createLeakedToken($tokenSetup);

        $response = $this->report([
            'token' => $token,
            'source' => self::SOURCE,
            'url' => self::URL,
        ]);

        $this->assertJsonBody(expectedStatus: Response::HTTP_ACCEPTED, expectedBody: '{}', response: $response);
        $this->assertRevokedBy(connection: $connection, userId: $ownerId);
        $expectedLeak = [
            McpTokenLeak::PARAM_ORIGIN => McpLeakedTokenOrigin::Public->value,
            McpTokenLeak::PARAM_SOURCE => self::SOURCE,
            McpTokenLeak::PARAM_URL => self::URL,
            McpTokenLeak::PARAM_TOKEN_KIND => $expectedKind->value,
        ];
        self::assertSame([$expectedLeak], array_map(
            static fn (array $record): mixed => $record[ApiLog::FIELD_PARAMS],
            $this->getLeakRecords(),
        ));
        $alert = $this->findRevocationAlert($connection);
        self::assertSame(ApiAlertResolution::AutoDisconnected, $alert->getResolution());
        self::assertEquals($expectedLeak, $alert->getEvidence()['leak']);
        self::assertSame($ownerId, $alert->getCreatedBy()->getId());
        $this->assertNoAuditLogSent();
        $this->assertNotLogged(secret: $token, expectedLevel: Level::Info);
    }

    /**
     * @return iterable<string, array{tokenSetup: string, expectedKind: McpTokenKind, ownerId: int}>
     */
    public static function currentTokenDataProvider(): iterable
    {
        $row = ['expectedKind' => McpTokenKind::PersonalAccessToken, 'ownerId' => UserFixtures::TOKEN_MANAGER_ID];

        yield 'personal access token' => [...$row, 'tokenSetup' => self::TOKEN_PAT];
        yield 'personal access token of the old format' => [...$row, 'tokenSetup' => self::TOKEN_PAT_LEGACY];
        yield 'personal access token of a disabled user' => [...$row, 'tokenSetup' => self::TOKEN_PAT_DISABLED, 'ownerId' => UserFixtures::DISABLED_ID];
        yield 'access token' => [...$row, 'tokenSetup' => self::TOKEN_ACCESS, 'expectedKind' => McpTokenKind::AccessToken];
        yield 'expired last access token' => [...$row, 'tokenSetup' => self::TOKEN_ACCESS_EXPIRED, 'expectedKind' => McpTokenKind::AccessToken];
        yield 'refresh token' => [...$row, 'tokenSetup' => self::TOKEN_REFRESH, 'expectedKind' => McpTokenKind::RefreshToken];
        yield 'refresh token of the old format' => [...$row, 'tokenSetup' => self::TOKEN_REFRESH_LEGACY, 'expectedKind' => McpTokenKind::RefreshToken];
    }

    #[DataProvider('ignoredTokenDataProvider')]
    public function testReportOfAnInvalidTokenDoesNothing(string $tokenSetup): void
    {
        [$token, $connection] = $this->createIgnoredToken($tokenSetup);
        $revokedAt = $this->findRevokedAt($connection);

        $response = $this->report(['token' => $token]);

        $this->assertJsonBody(expectedStatus: Response::HTTP_ACCEPTED, expectedBody: '{}', response: $response);
        self::assertSame([], $this->getLeakRecords());
        self::assertSame([], $this->findAlertsOfRevocation($connection));
        self::assertEquals($revokedAt, $this->findRevokedAt($connection));
    }

    /**
     * @return iterable<string, array{tokenSetup: string}>
     */
    public static function ignoredTokenDataProvider(): iterable
    {
        yield 'unknown selector' => ['tokenSetup' => self::IGNORED_UNKNOWN_SELECTOR];
        yield 'wrong secret of a personal access token' => ['tokenSetup' => self::IGNORED_WRONG_SECRET];
        yield 'wrong secret of a grant' => ['tokenSetup' => self::IGNORED_WRONG_GRANT_SECRET];
        yield 'previous refresh token after a rotation' => ['tokenSetup' => self::IGNORED_PREVIOUS_REFRESH];
        yield 'foreign prefix' => ['tokenSetup' => self::IGNORED_FOREIGN];
        yield 'revoked personal access token' => ['tokenSetup' => self::IGNORED_REVOKED];
        yield 'expired personal access token' => ['tokenSetup' => self::IGNORED_EXPIRED];
        yield 'access token of a revoked grant' => ['tokenSetup' => self::IGNORED_REVOKED_GRANT];
        yield 'access token of the old format' => ['tokenSetup' => self::IGNORED_ACCESS_LEGACY];
    }

    #[DataProvider('invalidRequestDataProvider')]
    public function testInvalidRequest(string $content): void
    {
        $response = $this->sendReport(uri: McpOAuthTestConfiguration::LEAKED_TOKENS_PATH, content: $content);

        $this->assertJsonBody(expectedStatus: Response::HTTP_BAD_REQUEST, expectedBody: self::INVALID_REQUEST_BODY, response: $response);
    }

    /**
     * @return iterable<string, array{content: string}>
     */
    public static function invalidRequestDataProvider(): iterable
    {
        yield 'not JSON' => ['content' => 'token'];
        yield 'JSON list' => ['content' => '["token"]'];
        yield 'JSON string' => ['content' => '"token"'];
        yield 'empty object' => ['content' => '{}'];
        yield 'missing token' => ['content' => '{"source":"example"}'];
        yield 'empty token' => ['content' => '{"token":""}'];
        yield 'token as a number' => ['content' => '{"token":1}'];
        yield 'token over the limit' => ['content' => sprintf('{"token":"%s"}', str_repeat('a', McpLeakedTokenReport::TOKEN_MAX_LENGTH + 1))];
        yield 'body over the limit' => ['content' => self::padJson('{"token":"example"}', McpLeakedTokenReport::PUBLIC_CONTENT_MAX_BYTES + 1)];
    }

    public function testBodyAtTheLimitIsAccepted(): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $content = self::padJson(json_encode(['token' => $result->token], JSON_THROW_ON_ERROR), McpLeakedTokenReport::PUBLIC_CONTENT_MAX_BYTES);

        $response = $this->sendReport(uri: McpOAuthTestConfiguration::LEAKED_TOKENS_PATH, content: $content);

        $this->assertJsonBody(expectedStatus: Response::HTTP_ACCEPTED, expectedBody: '{}', response: $response);
        self::assertNotNull($this->getStoredToken((int) $result->personalAccessToken->getId())->getRevokedAt());
    }

    #[DataProvider('storedSourceAndUrlDataProvider')]
    public function testSourceAndUrlAreStored(string $source, string $url, ?string $expectedSource, ?string $expectedUrl): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);

        $this->report(['token' => $result->token, 'source' => $source, 'url' => $url]);

        $records = $this->getLeakRecords();
        self::assertCount(1, $records);
        self::assertSame($expectedSource, $records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_SOURCE]);
        self::assertSame(
            null === $expectedUrl ? null : mb_substr(string: $expectedUrl, start: 0, length: ApiLog::PARAMS_TEXT_MAX_LENGTH),
            $records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_URL],
        );
        $leak = $this->findRevocationAlert($result->personalAccessToken->getMcpConnection())->getEvidence()['leak'];
        self::assertSame($expectedSource, $leak[McpTokenLeak::PARAM_SOURCE]);
        self::assertSame($expectedUrl, $leak[McpTokenLeak::PARAM_URL]);
    }

    /**
     * @return iterable<string, array{source: string, url: string, expectedSource: string|null, expectedUrl: string|null}>
     */
    public static function storedSourceAndUrlDataProvider(): iterable
    {
        $urlPrefix = 'https://paste.example.com/';
        $longUrl = $urlPrefix . str_repeat('a', McpLeakedTokenReport::URL_MAX_LENGTH + 1 - strlen($urlPrefix));

        yield 'texts over the limits' => [
            'source' => str_repeat('s', McpLeakedTokenReport::SOURCE_MAX_LENGTH + 1),
            'url' => $longUrl,
            'expectedSource' => str_repeat('s', McpLeakedTokenReport::SOURCE_MAX_LENGTH),
            'expectedUrl' => substr(string: $longUrl, offset: 0, length: McpLeakedTokenReport::URL_MAX_LENGTH),
        ];
        yield 'empty URL' => ['source' => self::SOURCE, 'url' => '', 'expectedSource' => self::SOURCE, 'expectedUrl' => null];
        yield 'upper case scheme' => ['source' => self::SOURCE, 'url' => 'HTTP://PASTE.EXAMPLE.COM/1', 'expectedSource' => self::SOURCE, 'expectedUrl' => 'HTTP://PASTE.EXAMPLE.COM/1'];
        yield 'script URL' => ['source' => self::SOURCE, 'url' => 'javascript:alert(1)', 'expectedSource' => self::SOURCE, 'expectedUrl' => null];
        yield 'FTP URL' => ['source' => self::SOURCE, 'url' => 'ftp://paste.example.com/1', 'expectedSource' => self::SOURCE, 'expectedUrl' => null];
        yield 'URL without a scheme' => ['source' => self::SOURCE, 'url' => 'paste.example.com/1', 'expectedSource' => self::SOURCE, 'expectedUrl' => null];
    }

    #[DataProvider('tokenInTextsDataProvider')]
    public function testSourceAndUrlWithATokenAreNotStored(string $textForm, bool $isReportedToken): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $token = $isReportedToken ? $result->token : $this->createToken(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->token;
        $text = $this->createTokenText(token: $token, textForm: $textForm);

        $this->report(['token' => $result->token, 'source' => 'paste ' . $text, 'url' => self::URL . '?token=' . $text]);

        $records = $this->getLeakRecords();
        self::assertCount(1, $records);
        self::assertNull($records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_SOURCE]);
        self::assertNull($records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_URL]);
        $leak = $this->findRevocationAlert($result->personalAccessToken->getMcpConnection())->getEvidence()['leak'];
        self::assertNull($leak[McpTokenLeak::PARAM_SOURCE]);
        self::assertNull($leak[McpTokenLeak::PARAM_URL]);
    }

    /**
     * @return iterable<string, array{textForm: string, isReportedToken: bool}>
     */
    public static function tokenInTextsDataProvider(): iterable
    {
        yield 'plain token' => ['textForm' => self::TEXT_PLAIN, 'isReportedToken' => true];
        yield 'percent-encoded token' => ['textForm' => self::TEXT_ENCODED, 'isReportedToken' => true];
        yield 'another plain token' => ['textForm' => self::TEXT_PLAIN, 'isReportedToken' => false];
        yield 'another percent-encoded token' => ['textForm' => self::TEXT_ENCODED, 'isReportedToken' => false];
        yield 'another percent-encoded token in upper case' => ['textForm' => self::TEXT_ENCODED_UPPER_CASE, 'isReportedToken' => false];
        yield 'another token after an unfinished escape' => ['textForm' => self::TEXT_AFTER_AN_ESCAPE, 'isReportedToken' => false];
        yield 'another partly encoded token after an unfinished escape' => ['textForm' => self::TEXT_PARTLY_ENCODED_AFTER_AN_ESCAPE, 'isReportedToken' => false];
    }

    public function testRateLimit(): void
    {
        $this->exhaustRateLimit();

        $response = $this->report(['token' => self::FOREIGN_TOKEN]);

        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
        self::assertTrue($response->headers->has('Retry-After'));
    }

    public function testAlreadyRevokedConnectionWritesNothingTwice(): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);

        $this->report(['token' => $result->token]);
        $firstRecords = count($this->getLeakRecords());
        $this->report(['token' => $result->token]);

        self::assertSame(1, $firstRecords + count($this->getLeakRecords()));
        self::assertCount(1, $this->findAlertsOfRevocation($result->personalAccessToken->getMcpConnection()));
    }

    public function testGithubReportRevokesTokens(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $content = json_encode([
            ['token' => $personalAccessToken->token, 'type' => 'anzu_personal_access_token', 'url' => self::URL, 'source' => 'commit'],
            ['token' => $tokens->accessToken, 'type' => 'anzu_access_token', 'url' => self::URL, 'source' => 'issue'],
            ['token' => self::FOREIGN_TOKEN, 'type' => 'other', 'url' => self::URL, 'source' => 'commit'],
        ], JSON_THROW_ON_ERROR);

        $response = $this->sendGithubReport($content);

        $this->assertJsonBody(expectedStatus: Response::HTTP_OK, expectedBody: '[]', response: $response);
        self::assertSame(
            [
                [
                    McpTokenLeak::PARAM_ORIGIN => McpLeakedTokenOrigin::Github->value,
                    McpTokenLeak::PARAM_SOURCE => 'commit',
                    McpTokenLeak::PARAM_URL => self::URL,
                    McpTokenLeak::PARAM_TOKEN_KIND => McpTokenKind::PersonalAccessToken->value,
                ],
                [
                    McpTokenLeak::PARAM_ORIGIN => McpLeakedTokenOrigin::Github->value,
                    McpTokenLeak::PARAM_SOURCE => 'issue',
                    McpTokenLeak::PARAM_URL => self::URL,
                    McpTokenLeak::PARAM_TOKEN_KIND => McpTokenKind::AccessToken->value,
                ],
            ],
            array_map(static fn (array $record): mixed => $record[ApiLog::FIELD_PARAMS], $this->getLeakRecords()),
        );
    }

    /**
     * @param array<string, string> $headers
     */
    #[DataProvider('refusedSignatureDataProvider')]
    public function testGithubRefusesTheSignature(array $headers, ?string $signedKeyIdentifier, bool $isOtherContentSigned): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $content = json_encode([['token' => $result->token, 'type' => 'anzu_personal_access_token']], JSON_THROW_ON_ERROR);
        if (is_string($signedKeyIdentifier)) {
            $headers[self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_SIGNATURE)] = $this->getGithubCallback()->sign(
                content: $isOtherContentSigned ? '[]' : $content,
                keyIdentifier: $signedKeyIdentifier,
            );
        }

        $response = $this->sendReport(uri: McpOAuthTestConfiguration::GITHUB_LEAKED_TOKENS_PATH, content: $content, headers: $headers);

        $this->assertJsonBody(expectedStatus: Response::HTTP_UNAUTHORIZED, expectedBody: '{}', response: $response);
        self::assertNull($this->getStoredToken((int) $result->personalAccessToken->getId())->getRevokedAt());
    }

    /**
     * @return iterable<string, array{headers: array<string, string>, signedKeyIdentifier: string|null, isOtherContentSigned: bool}>
     */
    public static function refusedSignatureDataProvider(): iterable
    {
        $identifierKey = self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_KEY_IDENTIFIER);
        $signatureKey = self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_SIGNATURE);
        $knownIdentifier = [$identifierKey => GithubSecretScanningMockClientCallback::KEY_IDENTIFIER];

        yield 'no headers' => ['headers' => [], 'signedKeyIdentifier' => null, 'isOtherContentSigned' => false];
        yield 'only the key identifier' => ['headers' => $knownIdentifier, 'signedKeyIdentifier' => null, 'isOtherContentSigned' => false];
        yield 'unknown key identifier' => [
            'headers' => [$identifierKey => 'unknown-key'],
            'signedKeyIdentifier' => GithubSecretScanningMockClientCallback::KEY_IDENTIFIER,
            'isOtherContentSigned' => false,
        ];
        yield 'signature of another body' => [
            'headers' => $knownIdentifier,
            'signedKeyIdentifier' => GithubSecretScanningMockClientCallback::KEY_IDENTIFIER,
            'isOtherContentSigned' => true,
        ];
        yield 'signature of another key' => [
            'headers' => $knownIdentifier,
            'signedKeyIdentifier' => GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER,
            'isOtherContentSigned' => false,
        ];
        yield 'signature that is not base64' => [
            'headers' => [...$knownIdentifier, $signatureKey => '***'],
            'signedKeyIdentifier' => null,
            'isOtherContentSigned' => false,
        ];
    }

    public function testGithubKeysAreCached(): void
    {
        $this->sendGithubReport('[]');
        $this->sendGithubReport('[]');

        self::assertSame(1, $this->getGithubCallback()->countRequests());
    }

    public function testGithubUnknownKeyIsFetchedAtMostOncePerInterval(): void
    {
        $this->sendGithubReport('[]');
        $this->getGithubCallback()->rotate();

        $response = $this->sendGithubReport(content: '[]', keyIdentifier: GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER);

        $this->assertJsonBody(expectedStatus: Response::HTTP_UNAUTHORIZED, expectedBody: '{}', response: $response);
        self::assertSame(1, $this->getGithubCallback()->countRequests());

        $this->shiftKeysFetchedAt();
        $response = $this->sendGithubReport(content: '[]', keyIdentifier: GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER);

        $this->assertJsonBody(expectedStatus: Response::HTTP_OK, expectedBody: '[]', response: $response);
        self::assertSame(2, $this->getGithubCallback()->countRequests());
    }

    public function testGithubKeysUnavailable(): void
    {
        $this->getGithubCallback()->fail();

        $first = $this->sendGithubReport('[]');
        $second = $this->sendGithubReport('[]');

        $this->assertJsonBody(expectedStatus: Response::HTTP_SERVICE_UNAVAILABLE, expectedBody: '{}', response: $first);
        $this->assertJsonBody(expectedStatus: Response::HTTP_SERVICE_UNAVAILABLE, expectedBody: '{}', response: $second);
        self::assertSame(1, $this->getGithubCallback()->countRequests());
    }

    public function testGithubFailedRefreshKeepsTheStoredKeys(): void
    {
        $this->sendGithubReport('[]');
        $this->shiftKeysFetchedAt();
        $this->resetServicesBeforeArming();
        $this->getGithubCallback()->fail();

        $unknownKey = $this->sendGithubReport(content: '[]', keyIdentifier: GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER);
        $storedKey = $this->sendGithubReport('[]');

        $this->assertJsonBody(expectedStatus: Response::HTTP_SERVICE_UNAVAILABLE, expectedBody: '{}', response: $unknownKey);
        $this->assertJsonBody(expectedStatus: Response::HTTP_OK, expectedBody: '[]', response: $storedKey);
    }

    public function testGithubBodyIsNotAList(): void
    {
        $response = $this->sendGithubReport('{"token":"example"}');

        $this->assertJsonBody(expectedStatus: Response::HTTP_BAD_REQUEST, expectedBody: self::INVALID_REQUEST_BODY, response: $response);
    }

    public function testGithubBodyOverTheLimit(): void
    {
        $response = $this->sendGithubReport(self::padJson('[]', McpLeakedTokenReport::GITHUB_CONTENT_MAX_BYTES + 1));

        $this->assertJsonBody(expectedStatus: Response::HTTP_BAD_REQUEST, expectedBody: self::INVALID_REQUEST_BODY, response: $response);
        self::assertSame(0, $this->getGithubCallback()->countRequests());
    }

    public function testGithubFetchStoresTheRecordFirst(): void
    {
        $this->sendGithubReport('[]');

        $record = $this->getRecordAtLastRequest();
        self::assertEquals(AnzuApp::date(), $record->fetchedAt);
        self::assertSame([], $record->publicKeys);
        self::assertTrue($record->fetchFailed);

        $this->getGithubCallback()->rotate();
        $this->shiftKeysFetchedAt();
        $this->sendGithubReport(content: '[]', keyIdentifier: GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER);

        $record = $this->getRecordAtLastRequest();
        self::assertEquals(AnzuApp::date(), $record->fetchedAt);
        self::assertSame(
            [GithubSecretScanningMockClientCallback::KEY_IDENTIFIER],
            array_map(static fn (GithubSecretScanningKeyDto $key): string => $key->keyIdentifier, $record->publicKeys),
        );
    }

    /**
     * @return array{string, McpConnection}
     */
    private function createLeakedToken(string $tokenSetup): array
    {
        if (self::TOKEN_PAT === $tokenSetup || self::TOKEN_PAT_DISABLED === $tokenSetup) {
            $result = $this->createToken(self::TOKEN_PAT === $tokenSetup ? UserFixtures::TOKEN_MANAGER_ID : UserFixtures::DISABLED_ID);

            return [$result->token, $result->personalAccessToken->getMcpConnection()];
        }
        if (self::TOKEN_PAT_LEGACY === $tokenSetup) {
            $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
            $plainToken = $this->getTokenUtil()->createPlainTokenFromValue(McpTokenKind::PersonalAccessToken, self::LEGACY_TOKEN)
                ?? throw new LogicException('The personal access token has no known format.');
            $personalAccessToken
                ->setSelector(null)
                ->setTokenHash($this->getTokenUtil()->createLegacyTokenHash($plainToken));
            $this->getEntityManager()->flush();

            return [self::LEGACY_TOKEN, $personalAccessToken->getMcpConnection()];
        }
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $connection = $this->getStoredGrant($grantId)->getMcpConnection();
        if (self::TOKEN_ACCESS_EXPIRED === $tokenSetup) {
            $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
        }
        if (self::TOKEN_REFRESH_LEGACY === $tokenSetup) {
            return [$this->createLegacyTokens($grantId)->refreshToken, $connection];
        }

        return [self::TOKEN_REFRESH === $tokenSetup ? $tokens->refreshToken : $tokens->accessToken, $connection];
    }

    /**
     * @return array{string, McpConnection|null}
     */
    private function createIgnoredToken(string $tokenSetup): array
    {
        if (self::IGNORED_FOREIGN === $tokenSetup) {
            return [self::FOREIGN_TOKEN, null];
        }
        if (in_array(needle: $tokenSetup, haystack: self::IGNORED_OF_A_GRANT, strict: true)) {
            $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
            $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
            if (self::IGNORED_PREVIOUS_REFRESH === $tokenSetup) {
                $this->createRefreshFields($tokens->refreshToken) |> $this->requestToken(...);
                $this->stampGrant((int) $grant->getId(), [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => new DateTimeImmutable(self::ROTATED_LONG_AGO)]);

                return [$tokens->refreshToken, $grant->getMcpConnection()];
            }
            if (self::IGNORED_REVOKED_GRANT === $tokenSetup) {
                $this->stampGrant((int) $grant->getId(), [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);

                return [$tokens->accessToken, $grant->getMcpConnection()];
            }
            if (self::IGNORED_ACCESS_LEGACY === $tokenSetup) {
                return [$this->createLegacyTokens((int) $grant->getId())->accessToken, $grant->getMcpConnection()];
            }

            return [$this->replaceSecret($tokens->refreshToken), $grant->getMcpConnection()];
        }
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $connection = $result->personalAccessToken->getMcpConnection();
        if (self::IGNORED_UNKNOWN_SELECTOR === $tokenSetup) {
            return [
                sprintf(
                    '%s%s_%s',
                    AbstractPersonalAccessToken::TOKEN_PREFIX,
                    McpOAuthTestConfiguration::UNKNOWN_SELECTOR,
                    McpOAuthTestConfiguration::UNKNOWN_SECRET,
                ),
                $connection,
            ];
        }
        if (self::IGNORED_REVOKED === $tokenSetup) {
            $result->personalAccessToken->setRevokedAt(new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO));
            $this->getEntityManager()->flush();
        }
        if (self::IGNORED_EXPIRED === $tokenSetup) {
            $this->getEntityManager()->getConnection()->update(
                table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
                data: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
                criteria: ['id' => $connection->id],
                types: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => Types::DATETIME_IMMUTABLE],
            );
        }
        if (self::IGNORED_WRONG_SECRET === $tokenSetup) {
            return [$this->replaceSecret($result->token), $connection];
        }

        return [$result->token, $connection];
    }

    private function createTokenText(string $token, string $textForm): string
    {
        $encodedToken = '%' . implode('%', str_split(bin2hex($token), 2));

        return match ($textForm) {
            self::TEXT_ENCODED => $encodedToken,
            self::TEXT_ENCODED_UPPER_CASE => strtoupper($encodedToken),
            self::TEXT_AFTER_AN_ESCAPE => '%2' . $token,
            self::TEXT_PARTLY_ENCODED_AFTER_AN_ESCAPE => '%2' . str_replace(search: '_', replace: '%5F', subject: $token),
            default => $token,
        };
    }

    private function replaceSecret(string $token): string
    {
        return substr(string: $token, offset: 0, length: -McpTokenUtil::SECRET_LENGTH) . McpOAuthTestConfiguration::UNKNOWN_SECRET;
    }

    private function findRevokedAt(?McpConnection $connection): ?DateTimeImmutable
    {
        if (null === $connection) {
            return null;
        }
        if ($connection->authMethod->is(McpAuthMethod::OAuth)) {
            return $this->getStoredGrant($connection->id)->getRevokedAt();
        }

        return $this->getStoredToken($connection->id)->getRevokedAt();
    }

    private function assertRevokedBy(McpConnection $connection, int $userId): void
    {
        $revokable = $connection->authMethod->is(McpAuthMethod::OAuth)
            ? $this->getStoredGrant($connection->id)
            : $this->getStoredToken($connection->id);

        self::assertNotNull($revokable->getRevokedAt());
        self::assertSame($userId, $revokable->getModifiedBy()->getId());
    }

    /**
     * @return list<AbstractApiAlert>
     */
    private function findAlertsOfRevocation(?McpConnection $connection): array
    {
        if (null === $connection) {
            return [];
        }

        return array_filter(
            $this->findAlerts($connection),
            static fn (AbstractApiAlert $alert): bool => TestLeakRevocationRule::CODE === $alert->getRule(),
        ) |> array_values(...);
    }

    private function findRevocationAlert(McpConnection $connection): AbstractApiAlert
    {
        $alerts = $this->findAlertsOfRevocation($connection);
        self::assertCount(1, $alerts);

        return $alerts[0];
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function getLeakRecords(): array
    {
        return array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => ApiLogConnectionOperation::LeakRevoked->value === $record[ApiLog::FIELD_OPERATION],
        ) |> array_values(...);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function report(array $payload): Response
    {
        return $this->sendReport(uri: McpOAuthTestConfiguration::LEAKED_TOKENS_PATH, content: json_encode($payload, JSON_THROW_ON_ERROR));
    }

    private function assertJsonBody(int $expectedStatus, string $expectedBody, Response $response): void
    {
        self::assertSame($expectedStatus, $response->getStatusCode());
        self::assertSame($expectedBody, $response->getContent());
    }

    private function shiftKeysFetchedAt(): void
    {
        $pool = $this->getKeysPool();
        $item = $pool->getItem(GithubSecretScanningKeyResolver::CACHE_KEY);
        $record = $this->getSerializer()->deserialize((string) $item->get(), GithubSecretScanningKeysRecordDto::class);
        $pool->save($item->set($this->getSerializer()->serialize(new GithubSecretScanningKeysRecordDto(
            fetchedAt: $record->fetchedAt->modify(sprintf('-%d seconds', GithubSecretScanningKeyResolver::REFETCH_INTERVAL_SECONDS + 1)),
            publicKeys: $record->publicKeys,
            fetchFailed: $record->fetchFailed,
        ))));
    }

    private function getRecordAtLastRequest(): GithubSecretScanningKeysRecordDto
    {
        return $this->getSerializer()->deserialize(
            (string) $this->getGithubCallback()->getRecordAtLastRequest(),
            GithubSecretScanningKeysRecordDto::class,
        );
    }

    private static function padJson(string $json, int $bytes): string
    {
        return $json . str_repeat(' ', $bytes - strlen($json));
    }

    private function getKeysPool(): CacheItemPoolInterface
    {
        return self::getContainer()->get(McpOAuthTestConfiguration::GITHUB_KEYS_CACHE_POOL);
    }

    private function getSerializer(): Serializer
    {
        return self::getContainer()->get(Serializer::class);
    }
}
