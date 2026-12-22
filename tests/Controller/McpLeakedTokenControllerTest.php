<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\GithubSecretScanningKeysRecordDto;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\McpLeakedTokenReport;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\GithubSecretScanningKeyResolver;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestLeakRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\GithubSecretScanningMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Doctrine\Persistence\ManagerRegistry;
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
    private const string TOKEN_ACCESS = 'accessToken';
    private const string TOKEN_ACCESS_EXPIRED = 'accessTokenExpired';
    private const string TOKEN_REFRESH = 'refreshToken';
    private const string TOKEN_REFRESH_LEGACY = 'refreshTokenLegacy';
    private const string IGNORED_WRONG_SECRET = 'wrongSecret';
    private const string IGNORED_WRONG_GRANT_SECRET = 'wrongGrantSecret';
    private const string TEXT_PLAIN = 'plain';
    private const string TEXT_ENCODED = 'encoded';

    #[DataProvider('currentTokenDataProvider')]
    public function testReportRevokesTheCurrentToken(string $tokenSetup, McpTokenKind $expectedKind): void
    {
        [$token, $connection] = $this->createLeakedToken($tokenSetup);

        $response = $this->report([
            McpLeakedTokenReport::FIELD_TOKEN => "\u{00A0}" . $token . "\n",
            McpLeakedTokenReport::FIELD_SOURCE => self::SOURCE,
            McpLeakedTokenReport::FIELD_URL => self::URL,
        ]);

        $this->assertJsonBody(expectedStatus: Response::HTTP_ACCEPTED, expectedBody: '{}', response: $response);
        $this->assertRevokedBy(connection: $connection, userId: UserFixtures::TOKEN_MANAGER_ID);
        $expectedLeak = [
            McpTokenLeak::PARAM_ORIGIN => McpLeakedTokenOrigin::Public->value,
            McpTokenLeak::PARAM_SOURCE => self::SOURCE,
            McpTokenLeak::PARAM_URL => self::URL,
            McpTokenLeak::PARAM_TOKEN_KIND => $expectedKind->value,
        ];
        self::assertSame([$expectedLeak], array_map(
            static fn (array $record): mixed => $record[ApiLog::FIELD_PARAMS],
            $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::LeakRevoked),
        ));
        $alert = $this->findRevocationAlert($connection);
        self::assertSame(ApiAlertResolution::AutoDisconnected, $alert->getResolution());
        self::assertEquals($expectedLeak, $alert->getEvidence()[self::EVIDENCE_LEAK]);
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $alert->getCreatedBy()->getId());
        $this->assertNoAuditLogSent();
        $this->assertNotLogged(secret: $token, expectedLevel: Level::Info);
    }

    /**
     * @return iterable<string, array{tokenSetup: string, expectedKind: McpTokenKind}>
     */
    public static function currentTokenDataProvider(): iterable
    {
        $row = ['expectedKind' => McpTokenKind::PersonalAccessToken];

        yield 'personal access token' => [...$row, 'tokenSetup' => self::TOKEN_PAT];
        yield 'personal access token of the old format' => [...$row, 'tokenSetup' => self::TOKEN_PAT_LEGACY];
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

        $response = $this->report([McpLeakedTokenReport::FIELD_TOKEN => $token]);

        $this->assertJsonBody(expectedStatus: Response::HTTP_ACCEPTED, expectedBody: '{}', response: $response);
        self::assertSame([], $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::LeakRevoked));
        self::assertSame([], $this->findAlertsOfRevocation($connection));
        self::assertEquals($revokedAt, $this->findRevokedAt($connection));
    }

    /**
     * @return iterable<string, array{tokenSetup: string}>
     */
    public static function ignoredTokenDataProvider(): iterable
    {
        yield 'wrong secret of a personal access token' => ['tokenSetup' => self::IGNORED_WRONG_SECRET];
        yield 'wrong secret of a grant' => ['tokenSetup' => self::IGNORED_WRONG_GRANT_SECRET];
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
        yield 'missing token' => ['content' => '{"source":"example"}'];
        yield 'body over the limit' => ['content' => self::padJson('{"token":"example"}', McpLeakedTokenReport::PUBLIC_CONTENT_MAX_BYTES + 1)];
    }

    public function testUrlWithAScriptIsNotStored(): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);

        $this->report([McpLeakedTokenReport::FIELD_TOKEN => $result->token, McpLeakedTokenReport::FIELD_SOURCE => self::SOURCE, McpLeakedTokenReport::FIELD_URL => 'javascript:alert(1)']);

        $records = $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::LeakRevoked);
        self::assertCount(1, $records);
        self::assertSame(self::SOURCE, $records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_SOURCE]);
        self::assertNull($records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_URL]);
        $leak = $this->findRevocationAlert($result->personalAccessToken->getMcpConnection())->getEvidence()[self::EVIDENCE_LEAK];
        self::assertSame(self::SOURCE, $leak[McpTokenLeak::PARAM_SOURCE]);
        self::assertNull($leak[McpTokenLeak::PARAM_URL]);
    }

    #[DataProvider('tokenInTextsDataProvider')]
    public function testSourceAndUrlWithATokenAreNotStored(string $textForm): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $token = $this->createToken(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->token;
        $text = $this->createTokenText(token: $token, textForm: $textForm);

        $this->report([McpLeakedTokenReport::FIELD_TOKEN => $result->token, McpLeakedTokenReport::FIELD_SOURCE => 'paste ' . $text, McpLeakedTokenReport::FIELD_URL => self::URL . '?token=' . $text]);

        $records = $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::LeakRevoked);
        self::assertCount(1, $records);
        self::assertNull($records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_SOURCE]);
        self::assertNull($records[0][ApiLog::FIELD_PARAMS][McpTokenLeak::PARAM_URL]);
        $leak = $this->findRevocationAlert($result->personalAccessToken->getMcpConnection())->getEvidence()[self::EVIDENCE_LEAK];
        self::assertNull($leak[McpTokenLeak::PARAM_SOURCE]);
        self::assertNull($leak[McpTokenLeak::PARAM_URL]);
    }

    /**
     * @return iterable<string, array{textForm: string}>
     */
    public static function tokenInTextsDataProvider(): iterable
    {
        yield 'another plain token' => ['textForm' => self::TEXT_PLAIN];
        yield 'another percent-encoded token' => ['textForm' => self::TEXT_ENCODED];
    }

    public function testRateLimit(): void
    {
        $this->exhaustRateLimit();

        $response = $this->report([McpLeakedTokenReport::FIELD_TOKEN => self::FOREIGN_TOKEN]);

        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
        self::assertTrue($response->headers->has('Retry-After'));
    }

    public function testGithubReportRevokesTokens(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $content = json_encode([
            [McpLeakedTokenReport::FIELD_TOKEN => $personalAccessToken->token, 'type' => 'anzu_personal_access_token', McpLeakedTokenReport::FIELD_URL => self::URL, McpLeakedTokenReport::FIELD_SOURCE => 'commit'],
            [McpLeakedTokenReport::FIELD_TOKEN => $tokens->accessToken, 'type' => 'anzu_access_token', McpLeakedTokenReport::FIELD_URL => self::URL, McpLeakedTokenReport::FIELD_SOURCE => 'issue'],
            [McpLeakedTokenReport::FIELD_TOKEN => self::FOREIGN_TOKEN, 'type' => 'other', McpLeakedTokenReport::FIELD_URL => self::URL, McpLeakedTokenReport::FIELD_SOURCE => 'commit'],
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
            array_map(static fn (array $record): mixed => $record[ApiLog::FIELD_PARAMS], $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::LeakRevoked)),
        );
    }

    public function testGithubBatchStopsWhenTheAlertOfATokenFails(): void
    {
        $failing = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $next = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $this->createAlert(connection: $failing->personalAccessToken->getMcpConnection());
        $content = json_encode([
            [McpLeakedTokenReport::FIELD_TOKEN => $failing->token],
            [McpLeakedTokenReport::FIELD_TOKEN => $next->token],
        ], JSON_THROW_ON_ERROR);
        $nextConnection = $next->personalAccessToken->getMcpConnection();
        $this->resetServicesBeforeArming();
        self::getContainer()->get(FailingFlushListener::class)->arm();

        $response = $this->sendGithubReport($content);

        self::assertSame(Response::HTTP_INTERNAL_SERVER_ERROR, $response->getStatusCode());
        self::getContainer()->get(ManagerRegistry::class)->resetManager();
        self::assertNotNull($this->findRevokedAt($failing->personalAccessToken->getMcpConnection()));
        self::assertNull($this->findRevokedAt($nextConnection));

        $response = $this->sendGithubReport($content);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame(ApiAlertResolution::AutoDisconnected, $this->findRevocationAlert($nextConnection)->getResolution());
    }

    /**
     * @param array<string, string> $headers
     */
    #[DataProvider('refusedSignatureDataProvider')]
    public function testGithubRefusesTheSignature(array $headers, ?string $signedKeyIdentifier, bool $isOtherContentSigned): void
    {
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $content = json_encode([[McpLeakedTokenReport::FIELD_TOKEN => $result->token, 'type' => 'anzu_personal_access_token']], JSON_THROW_ON_ERROR);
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
        yield 'signature of another body' => [
            'headers' => $knownIdentifier,
            'signedKeyIdentifier' => GithubSecretScanningMockClientCallback::KEY_IDENTIFIER,
            'isOtherContentSigned' => true,
        ];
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

    public function testGithubFailedRefreshKeepsTheStoredKeys(): void
    {
        $this->sendGithubReport('[]');
        $this->shiftKeysFetchedAt();
        $this->resetServicesBeforeArming();
        $this->getGithubCallback()->fail();

        $unknownKey = $this->sendGithubReport(content: '[]', keyIdentifier: GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER);
        $unknownKeyAgain = $this->sendGithubReport(content: '[]', keyIdentifier: GithubSecretScanningMockClientCallback::ROTATED_KEY_IDENTIFIER);
        $storedKey = $this->sendGithubReport('[]');

        $this->assertJsonBody(expectedStatus: Response::HTTP_SERVICE_UNAVAILABLE, expectedBody: '{}', response: $unknownKey);
        $this->assertJsonBody(expectedStatus: Response::HTTP_SERVICE_UNAVAILABLE, expectedBody: '{}', response: $unknownKeyAgain);
        $this->assertJsonBody(expectedStatus: Response::HTTP_OK, expectedBody: '[]', response: $storedKey);
    }

    /**
     * @return array{string, McpConnection}
     */
    private function createLeakedToken(string $tokenSetup): array
    {
        if (self::TOKEN_PAT === $tokenSetup) {
            $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);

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
     * @return array{string, McpConnection}
     */
    private function createIgnoredToken(string $tokenSetup): array
    {
        if (self::IGNORED_WRONG_GRANT_SECRET === $tokenSetup) {
            $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);

            return [$this->replaceSecret($tokens->refreshToken), $this->findGrantByRefreshToken($tokens->refreshToken)->getMcpConnection()];
        }
        $result = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);

        return [$this->replaceSecret($result->token), $result->personalAccessToken->getMcpConnection()];
    }

    private function createTokenText(string $token, string $textForm): string
    {
        $encodedToken = '%' . implode('%', str_split(bin2hex($token), 2));

        return match ($textForm) {
            self::TEXT_ENCODED => $encodedToken,
            default => $token,
        };
    }

    private function replaceSecret(string $token): string
    {
        return substr(string: $token, offset: 0, length: -McpTokenUtil::SECRET_LENGTH) . McpOAuthTestConfiguration::UNKNOWN_SECRET;
    }

    private function findRevokedAt(McpConnection $connection): ?DateTimeImmutable
    {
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
