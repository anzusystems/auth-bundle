<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\Security\Grant;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use RedisException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthAccessTokenAuthenticatorTest extends AbstractControllerTestCase
{
    use McpOAuthTestTrait;

    private const string AUTHORIZATION_SERVER_PARAMETER = 'HTTP_AUTHORIZATION';
    private const string WWW_AUTHENTICATE_HEADER = 'WWW-Authenticate';
    private const string WWW_AUTHENTICATE = 'Bearer resource_metadata="' . McpOAuthTestConfiguration::ISSUER
        . '/.well-known/oauth-protected-resource/mcp", scope="mcp"';
    private const string INVALID_TOKEN = ', error="invalid_token"';
    private const string CLOSED_REDIS_HOST = '127.0.0.1';
    private const int CLOSED_REDIS_PORT = 1;

    #[DataProvider('missingTokenDataProvider')]
    public function testMissingTokenStartsTheOAuthFlow(?string $authorization): void
    {
        if (is_string($authorization)) {
            self::$client->setServerParameter(self::AUTHORIZATION_SERVER_PARAMETER, $authorization);
        }

        self::$client->request(Request::METHOD_GET, self::MCP_URI);

        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        self::assertSame(self::WWW_AUTHENTICATE, self::$client->getResponse()->headers->get(self::WWW_AUTHENTICATE_HEADER));
    }

    /**
     * @return iterable<string, array{string|null}>
     */
    public static function missingTokenDataProvider(): iterable
    {
        yield 'without the header' => [null];
        yield 'basic credentials' => ['Basic ZXhhbXBsZTpleGFtcGxl'];
        yield 'another bearer token' => ['Bearer example'];
    }

    /**
     * @param array<string, DateTimeImmutable|string> $columns
     */
    #[DataProvider('invalidTokenDataProvider')]
    public function testInvalidToken(array $columns, bool $disableUser = false, bool $unknownToken = false): void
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
        $accessToken = $unknownToken ? AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX . str_repeat('0', 64) : $tokens->accessToken;

        $response = $this->requestMcpEndpoint($accessToken);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame(self::WWW_AUTHENTICATE . self::INVALID_TOKEN, $response->headers->get(self::WWW_AUTHENTICATE_HEADER));
    }

    /**
     * @return iterable<string, array{0: array<string, DateTimeImmutable|string>, 1?: bool, 2?: bool}>
     */
    public static function invalidTokenDataProvider(): iterable
    {
        yield 'unknown token' => [[], false, true];
        yield 'revoked grant' => [[McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable('-1 hour')]];
        yield 'expired grant' => [[McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable('-1 hour')]];
        yield 'grant of another resource' => [[McpOAuthTestConfiguration::GRANT_COLUMN_RESOURCE => McpOAuthTestConfiguration::OTHER_RESOURCE]];
        yield 'disabled user' => [[], true];
    }

    public function testRevocationAppliesAtOnce(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        self::getContainer()->get(McpOAuthGrantFacade::class)->revoke($this->findGrantByRefreshToken($tokens->refreshToken));

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame(self::WWW_AUTHENTICATE . self::INVALID_TOKEN, $response->headers->get(self::WWW_AUTHENTICATE_HEADER));
    }

    public function testUnavailableRedisAsksTheClientToRetry(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $this->connectRedisToAClosedPort();

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_SERVICE_UNAVAILABLE, $response->getStatusCode());
        self::assertSame((string) McpOAuthResponseFactory::RETRY_AFTER_SECONDS, $response->headers->get('Retry-After'));
    }

    public function testPersonalAccessTokenKeepsItsOwnAnswer(): void
    {
        $response = $this->requestMcpEndpoint(AbstractPersonalAccessToken::TOKEN_PREFIX . str_repeat('0', 64));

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
        self::assertEqualsWithDelta(
            new DateTimeImmutable()->getTimestamp(),
            $this->getStoredGrant((int) $grant->getId())->getLastUsedAt()->getTimestamp(),
            60,
        );
    }

    public function testRecentLastUsedAtIsKept(): void
    {
        $tokens = $this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
        $lastUsedAt = new DateTimeImmutable('-1 minute');
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => $lastUsedAt]);

        $response = $this->requestMcpEndpoint($tokens->accessToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame($lastUsedAt->getTimestamp(), $this->getStoredGrant($grantId)->getLastUsedAt()->getTimestamp());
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

    /**
     * phpredis reconnects by itself after close(), so only a host that refuses the connection fails every command.
     */
    private function connectRedisToAClosedPort(): void
    {
        try {
            $this->getMcpOAuthRedis()->connect(host: self::CLOSED_REDIS_HOST, port: self::CLOSED_REDIS_PORT);
        } catch (RedisException) {
            return;
        }

        self::fail('The Redis connection to a closed port succeeded.');
    }
}
