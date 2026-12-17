<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\Security\Grant;
use DateTimeImmutable;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthAccessTokenAuthenticatorTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string AUTHORIZATION_SERVER_PARAMETER = 'HTTP_AUTHORIZATION';
    private const string WWW_AUTHENTICATE_HEADER = 'WWW-Authenticate';
    private const string WWW_AUTHENTICATE = 'Bearer resource_metadata="' . McpOAuthTestConfiguration::ISSUER
        . '/.well-known/oauth-protected-resource/mcp", scope="mcp"';
    private const string INVALID_TOKEN = ', error="invalid_token"';
    private const string MALFORMED_TOKEN = AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX . 'malformed';
    private const string TOKEN_VALID = 'valid';
    private const string TOKEN_UNKNOWN_LEGACY = 'unknownLegacy';
    private const string TOKEN_UPPER_CASE = 'upperCase';
    private const string TOKEN_UNKNOWN_SELECTOR = 'unknownSelector';
    private const string TOKEN_OTHER_SECRET = 'otherSecret';

    #[DataProvider('missingTokenDataProvider')]
    public function testMissingTokenIsRecorded(?string $authorization, McpTokenFailureReason $expectedReason, ?McpTokenKind $expectedKind): void
    {
        if (is_string($authorization)) {
            self::$client->setServerParameter(self::AUTHORIZATION_SERVER_PARAMETER, $authorization);
        }

        self::$client->request(Request::METHOD_GET, self::MCP_URI);

        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        self::assertSame(self::WWW_AUTHENTICATE, self::$client->getResponse()->headers->get(self::WWW_AUTHENTICATE_HEADER));
        self::assertSame([[
            ApiLog::FIELD_FAILURE_REASON => $expectedReason->value,
            ApiLog::FIELD_TOKEN_KIND => $expectedKind?->value,
            ApiLog::FIELD_CREDENTIAL => null,
            ApiLog::FIELD_USER_ID => null,
        ]], $this->getSentAuthFailureRecords());
    }

    /**
     * @return iterable<string, array{string|null, McpTokenFailureReason, McpTokenKind|null}>
     */
    public static function missingTokenDataProvider(): iterable
    {
        yield 'without the header' => [null, McpTokenFailureReason::MissingToken, null];
        yield 'basic credentials' => ['Basic ZXhhbXBsZTpleGFtcGxl', McpTokenFailureReason::MissingToken, null];
        yield 'another bearer token' => ['Bearer example', McpTokenFailureReason::MalformedToken, null];
        yield 'refresh token' => [
            'Bearer ' . AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX . 'example',
            McpTokenFailureReason::MalformedToken,
            McpTokenKind::RefreshToken,
        ];
    }

    public function testMissingTokenIsRecordedWithinTheLimit(): void
    {
        $recorded = 0;
        for ($request = 0; $request <= McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT; ++$request) {
            self::$client->request(Request::METHOD_GET, self::MCP_URI);
            self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
            $recorded += count($this->getSentAuthFailureRecords());
        }

        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $recorded);
    }

    /**
     * @param array<string, DateTimeImmutable|int|string> $columns
     */
    #[DataProvider('invalidTokenDataProvider')]
    public function testInvalidToken(
        McpTokenFailureReason $expectedReason,
        bool $isGrantLogged,
        array $columns = [],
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
        $accessToken = $this->createAccessTokenVariant(token: $token, accessToken: $tokens->accessToken, selector: (string) $grant->getSelector());

        $response = $this->requestMcpEndpoint($accessToken);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame(self::WWW_AUTHENTICATE . self::INVALID_TOKEN, $response->headers->get(self::WWW_AUTHENTICATE_HEADER));
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => $expectedReason->value,
            'tokenKind' => McpTokenKind::AccessToken->value,
            'credentialType' => $isGrantLogged ? McpAuthMethod::OAuth->value : null,
            'credentialId' => $isGrantLogged ? $grantId : null,
            'userId' => $isGrantLogged ? $this->getStoredGrant($grantId)->getUser()->getId() : null,
            'clientId' => $isGrantLogged ? McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID : null,
        ]);
        $this->assertNotLogged(secret: $accessToken, expectedLevel: Level::Info);
        $connection = $isGrantLogged ? $this->getStoredGrant($grantId)->getMcpConnection() : null;
        self::assertSame([[
            ApiLog::FIELD_FAILURE_REASON => $expectedReason->value,
            ApiLog::FIELD_TOKEN_KIND => McpTokenKind::AccessToken->value,
            ApiLog::FIELD_CREDENTIAL => null === $connection ? null : $this->createCredentialRecord($connection),
            ApiLog::FIELD_USER_ID => $isGrantLogged ? $this->getStoredGrant($grantId)->getUser()->getId() : null,
        ]], $this->getSentAuthFailureRecords());
    }

    /**
     * @return iterable<string, array{0: McpTokenFailureReason, 1: bool, 2?: array<string, DateTimeImmutable|int|string>, 3?: bool, 4?: string}>
     */
    public static function invalidTokenDataProvider(): iterable
    {
        yield 'unknown token of the old format' => [McpTokenFailureReason::LegacyTokenRejected, false, [], false, self::TOKEN_UNKNOWN_LEGACY];
        yield 'upper-case token' => [McpTokenFailureReason::MalformedToken, false, [], false, self::TOKEN_UPPER_CASE];
        yield 'unknown selector' => [McpTokenFailureReason::UnknownToken, false, [], false, self::TOKEN_UNKNOWN_SELECTOR];
        yield 'known selector with another secret' => [McpTokenFailureReason::InvalidSecret, true, [], false, self::TOKEN_OTHER_SECRET];
        yield 'grant moved to another user' => [McpTokenFailureReason::InvalidSecret, true, [McpOAuthTestConfiguration::GRANT_COLUMN_USER_ID => UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID]];
        yield 'expired access token' => [McpTokenFailureReason::Expired, true, [McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'revoked grant' => [McpTokenFailureReason::Revoked, true, [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'revoked grant with an expired access token' => [McpTokenFailureReason::Revoked, true, [
            McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO),
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO),
        ]];
        yield 'expired grant' => [McpTokenFailureReason::Expired, true, [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]];
        yield 'grant of another resource' => [McpTokenFailureReason::ResourceMismatch, true, [McpOAuthTestConfiguration::GRANT_COLUMN_RESOURCE => McpOAuthTestConfiguration::OTHER_RESOURCE]];
        yield 'disabled user' => [McpTokenFailureReason::UserDisabled, true, [], true];
    }

    public function testLegacyTokenIsRejectedAfterTheSwitch(): void
    {
        $grantId = (int) $this->findGrantByRefreshToken($this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID)->refreshToken)->getId();
        $legacyTokens = $this->createLegacyTokens($grantId);

        $response = $this->requestMcpEndpoint($legacyTokens->accessToken);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame(self::WWW_AUTHENTICATE . self::INVALID_TOKEN, $response->headers->get(self::WWW_AUTHENTICATE_HEADER));
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => McpTokenFailureReason::LegacyTokenRejected->value,
            'tokenKind' => McpTokenKind::AccessToken->value,
            'credentialType' => null,
            'credentialId' => null,
            'userId' => null,
            'clientId' => null,
        ]);
    }

    public function testRefusedTokensWithoutARowAreLoggedWithinTheLimit(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);

        $loggedMalformedTokens = 0;
        $recordedMalformedTokens = 0;
        for ($request = 0; $request <= McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT; ++$request) {
            self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint(self::MALFORMED_TOKEN)->getStatusCode());
            $loggedMalformedTokens += $this->countRefusalLogs(McpTokenFailureReason::MalformedToken);
            $recordedMalformedTokens += count($this->getSentAuthFailureRecords());
        }
        $otherSecretToken = $this->createAccessTokenVariant(token: self::TOKEN_OTHER_SECRET, accessToken: $tokens->accessToken, selector: (string) $grant->getSelector());
        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($otherSecretToken)->getStatusCode());

        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $loggedMalformedTokens);
        self::assertSame($loggedMalformedTokens, $recordedMalformedTokens);
        self::assertSame(1, $this->countRefusalLogs(McpTokenFailureReason::InvalidSecret));
        self::assertCount(1, $this->getSentAuthFailureRecords());
    }

    public function testRefusedTokensOfAConnectionAreLoggedWithinTheConnectionLimit(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        $otherTokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $otherGrant = $this->findGrantByRefreshToken($otherTokens->refreshToken);
        $otherSecretToken = $this->createAccessTokenVariant(token: self::TOKEN_OTHER_SECRET, accessToken: $tokens->accessToken, selector: (string) $grant->getSelector());

        $logged = 0;
        $recorded = 0;
        for ($request = 0; $request <= McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT; ++$request) {
            self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($otherSecretToken)->getStatusCode());
            $logged += $this->countRefusalLogs(McpTokenFailureReason::InvalidSecret);
            $recorded += count($this->getSentAuthFailureRecords());
        }

        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $logged);
        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $recorded);

        $otherGrantToken = $this->createAccessTokenVariant(token: self::TOKEN_OTHER_SECRET, accessToken: $otherTokens->accessToken, selector: (string) $otherGrant->getSelector());
        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($otherGrantToken)->getStatusCode());
        self::assertSame(1, $this->countRefusalLogs(McpTokenFailureReason::InvalidSecret));
        self::assertCount(1, $this->getSentAuthFailureRecords());

        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint(self::MALFORMED_TOKEN)->getStatusCode());
        self::assertSame(1, $this->countRefusalLogs(McpTokenFailureReason::MalformedToken));
        self::assertCount(1, $this->getSentAuthFailureRecords());
    }

    public function testRevocationAppliesAtOnce(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        self::getContainer()->get(McpOAuthGrantFacade::class)->revoke(grant: $this->findGrantByRefreshToken($tokens->refreshToken), cause: McpConnectionRevocationCause::createByUser());

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame(self::WWW_AUTHENTICATE . self::INVALID_TOKEN, $response->headers->get(self::WWW_AUTHENTICATE_HEADER));
    }

    public function testNewTokenWorksWithoutRedis(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $this->connectRedisToAClosedPort();

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
    }

    public function testPersonalAccessTokenKeepsItsOwnAnswer(): void
    {
        $response = $this->requestMcpEndpoint(AbstractPersonalAccessToken::TOKEN_PREFIX . McpOAuthTestConfiguration::UNKNOWN_SECRET);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame('Bearer', $response->headers->get(self::WWW_AUTHENTICATE_HEADER));
    }

    /**
     * @param list<string>|null $readTools
     * @param list<string> $explicitReadTools
     * @param list<string> $writeTools
     */
    #[DataProvider('validTokenDataProvider')]
    public function testValidToken(?array $readTools, array $explicitReadTools, array $writeTools): void
    {
        $consent = new McpOAuthConsentDto();
        $consent->readTools = $readTools;
        $consent->explicitReadTools = $explicitReadTools;
        $consent->writeTools = $writeTools;
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID, $consent);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        $lastUsedAt = new DateTimeImmutable('-1 day');
        $this->stampGrant((int) $grant->getId(), [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => $lastUsedAt]);
        $lockingVersion = $grant->getLockingVersion();

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame(
            [
                'userId' => UserFixtures::TOKEN_MANAGER_ID,
                'readTools' => $readTools,
                'writeTools' => $writeTools,
                'explicitToolNames' => $explicitReadTools,
                'connection' => [
                    'authMethod' => McpAuthMethod::OAuth->value,
                    'id' => $grant->getId(),
                    'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
                    'clientName' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME,
                ],
            ],
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR),
        );
        $storedGrant = $this->getStoredGrant((int) $grant->getId());
        self::assertEqualsWithDelta(new DateTimeImmutable()->getTimestamp(), $storedGrant->getLastUsedAt()->getTimestamp(), 60);
        self::assertSame($lockingVersion, $storedGrant->getLockingVersion());
    }

    public function testRecentLastUsedAtIsKept(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $lastUsedAt = new DateTimeImmutable('-1 minute');
        $this->stampGrant($grantId, [
            McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => new DateTimeImmutable('-2 minutes'),
            McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => $lastUsedAt,
        ]);

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame($lastUsedAt->getTimestamp(), $this->getStoredGrant($grantId)->getLastUsedAt()->getTimestamp());
    }

    public function testFirstUseAfterARotationUpdatesLastUsedAt(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $rotatedAt = new DateTimeImmutable('-10 seconds');
        $this->stampGrant($grantId, [
            McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_ROTATED_AT => $rotatedAt,
            McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => $rotatedAt->modify('-1 second'),
        ]);

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertGreaterThan($rotatedAt->getTimestamp(), $this->getStoredGrant($grantId)->getLastUsedAt()->getTimestamp());
    }

    /**
     * @param array<string, int>|null $permissions
     * @param list<string> $expectedWriteTools
     */
    #[DataProvider('writeToolsDataProvider')]
    public function testWriteToolsFollowThePermissionOfTheUser(int $userId, ?array $permissions, array $expectedWriteTools): void
    {
        $consent = new McpOAuthConsentDto();
        $consent->writeTools = [ExampleTool::WRITE];
        $tokens = $this->runAuthorizationFlow($userId, $consent);
        if (is_array($permissions)) {
            $this->replaceOwnPermissions($userId, $permissions);
        }

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame(
            $expectedWriteTools,
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR)['writeTools'],
        );
    }

    /**
     * @return iterable<string, array{int, array<string, int>|null, list<string>}>
     */
    public static function writeToolsDataProvider(): iterable
    {
        yield 'user who keeps the permission' => [UserFixtures::TOKEN_MANAGER_ID, null, [ExampleTool::WRITE]];
        yield 'user who lost the permission' => [
            UserFixtures::TOKEN_MANAGER_ID,
            [McpPermission::MCP_CONNECT => Grant::ALLOW],
            [],
        ];
        yield 'super admin without the permission' => [UserFixtures::SUPER_ADMIN_ID, null, [ExampleTool::WRITE]];
    }

    /**
     * @return iterable<string, array{list<string>|null, list<string>, list<string>}>
     */
    public static function validTokenDataProvider(): iterable
    {
        yield 'every read tool' => [null, [], []];
        yield 'some read tools' => [[ExampleTool::READ], [], []];
        yield 'an explicit read tool' => [[], [ExampleTool::EXPLICIT_READ], []];
        yield 'a write tool' => [null, [], [ExampleTool::WRITE]];
    }

    private function createAccessTokenVariant(string $token, string $accessToken, string $selector): string
    {
        return match ($token) {
            self::TOKEN_UNKNOWN_LEGACY => AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX . McpOAuthTestConfiguration::UNKNOWN_SECRET,
            self::TOKEN_UPPER_CASE => AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX . (substr($accessToken, strlen(AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX)) |> strtoupper(...)),
            self::TOKEN_UNKNOWN_SELECTOR => sprintf('%s%s_%s', AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX, McpOAuthTestConfiguration::UNKNOWN_SELECTOR, substr($accessToken, -64)),
            self::TOKEN_OTHER_SECRET => sprintf('%s%s_%s', AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX, $selector, McpOAuthTestConfiguration::UNKNOWN_SECRET),
            default => $accessToken,
        };
    }

    private function countRefusalLogs(McpTokenFailureReason $reason): int
    {
        return array_filter(
            $this->getLogHandler()->getRecords(),
            static fn (LogRecord $record): bool => Level::Info === $record->level
                && McpTokenFailure::LOG_MESSAGE === $record->message
                && $reason->value === ($record->context['reason'] ?? null),
        ) |> count(...);
    }
}
