<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\Contracts\Security\Grant;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthGrantControllerTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string URI = '/mcp-oauth-grant';
    private const string TOOLS_URI = self::URI . '/tools';
    private const string REVOKE_URI_FORMAT = self::URI . '/%d/revoke';
    private const string USER_URI_FORMAT = self::URI . '/user/%d';
    private const int UNKNOWN_GRANT_ID = 999_999;

    public function testGetListReturnsOwnActiveGrants(): void
    {
        $olderGrantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $newerGrantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $this->stampGrant($olderGrantId, [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => new DateTimeImmutable('-2 days')]);
        $this->stampGrant($newerGrantId, [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => new DateTimeImmutable('-1 day')]);
        $this->stampGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable('-1 hour')]);
        $this->stampGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable('-1 hour')]);
        $this->stampGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable('-1 hour')]);
        $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(Request::METHOD_GET, self::URI);

        self::assertResponseIsSuccessful();
        self::assertSame([$newerGrantId, $olderGrantId], array_column($response, 'id'));
        self::assertSame('mcpOAuthGrant', $response[0]['_resourceName']);
        foreach (['refreshTokenHash', 'previousRefreshTokenHash', 'resource', 'user', 'revokedAt', 'lockingVersion'] as $hiddenField) {
            self::assertArrayNotHasKey($hiddenField, $response[0]);
        }
        foreach (['clientId', 'clientName', 'readTools', 'explicitReadTools', 'writeTools', 'expiresAt', 'lastUsedAt', 'createdBy'] as $field) {
            self::assertArrayHasKey($field, $response[0]);
        }
    }

    public function testUserWithoutPermissionListsAndRevokesOwnGrant(): void
    {
        $grantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $this->replaceOwnPermissions(UserFixtures::TOKEN_MANAGER_ID, [ExampleTool::READ => Grant::ALLOW]);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $list = $this->requestJson(Request::METHOD_GET, self::URI);

        self::assertResponseIsSuccessful();
        self::assertSame([$grantId], array_column($list, 'id'));

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseIsSuccessful();
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    public function testRevokeOwnGrant(): void
    {
        $grantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseIsSuccessful();
        self::assertSame($grantId, $response['id']);
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
        $this->assertAuditLogSent();
    }

    public function testRevokeKeepsTheTimeOfARevokedGrant(): void
    {
        $grantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $revokedAt = new DateTimeImmutable('-1 year');
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => $revokedAt]);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseIsSuccessful();
        self::assertSame($revokedAt->getTimestamp(), $this->getStoredGrant($grantId)->getRevokedAt()?->getTimestamp());
    }

    #[DataProvider('revokeNotFoundDataProvider')]
    public function testRevokeOfAnotherGrantIsNotFound(int $userId, bool $unknownGrant): void
    {
        $grantId = $unknownGrant ? self::UNKNOWN_GRANT_ID : $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->loginUser($userId);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
        if (false === $unknownGrant) {
            self::assertNull($this->getStoredGrant($grantId)->getRevokedAt());
        }
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function revokeNotFoundDataProvider(): iterable
    {
        yield 'grant of another user' => [UserFixtures::TOKEN_MANAGER_ID, false];
        yield 'unknown grant' => [UserFixtures::TOKEN_MANAGER_ID, true];
    }

    #[DataProvider('managerDataProvider')]
    public function testRevokeGrantOfAnotherUserWithManagePermission(int $userId): void
    {
        $grantId = $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->grantManagePermission($userId);
        $this->loginUser($userId);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseIsSuccessful();
        self::assertNotNull($this->getStoredGrant($grantId)->getRevokedAt());
        $this->assertAuditLogSent();
    }

    #[DataProvider('managerDataProvider')]
    public function testGetListByUserReturnsActiveGrantsOfThatUser(int $userId): void
    {
        $grantId = $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->stampGrant($this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable('-1 hour')]);
        $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $this->grantManagePermission($userId);
        $this->loginUser($userId);

        $response = $this->requestJson(Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));

        self::assertResponseIsSuccessful();
        self::assertSame([$grantId], array_column($response, 'id'));
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function managerDataProvider(): iterable
    {
        yield 'user with the permission' => [UserFixtures::TOKEN_MANAGER_ID];
        yield 'super admin' => [UserFixtures::SUPER_ADMIN_ID];
    }

    public function testGetListByUserWithoutPermissionIsForbidden(): void
    {
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
    }

    #[DataProvider('withoutLoginDataProvider')]
    public function testRequestWithoutLoginIsUnauthorized(string $method, string $uri): void
    {
        $this->requestJson($method, $uri);

        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function withoutLoginDataProvider(): iterable
    {
        yield 'get_list' => [Request::METHOD_GET, self::URI];
        yield 'get_tools' => [Request::METHOD_GET, self::TOOLS_URI];
        yield 'get_list_by_user' => [Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::TOKEN_MANAGER_ID)];
        yield 'revoke' => [Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, self::UNKNOWN_GRANT_ID)];
    }

    /**
     * @param list<array{name: string, writeTool: bool, category: string, explicitGrant: bool}> $expectedTools
     */
    #[DataProvider('toolsDataProvider')]
    public function testGetTools(int $userId, array $expectedTools): void
    {
        $this->loginUser($userId);

        $response = $this->requestJson(Request::METHOD_GET, self::TOOLS_URI);

        self::assertResponseIsSuccessful();
        self::assertSame($expectedTools, $response);
    }

    /**
     * @return iterable<string, array{int, list<array{name: string, writeTool: bool, category: string, explicitGrant: bool}>}>
     */
    public static function toolsDataProvider(): iterable
    {
        $read = self::createTool(name: ExampleTool::READ, writeTool: false, explicitGrant: false);
        $explicitRead = self::createTool(name: ExampleTool::EXPLICIT_READ, writeTool: false, explicitGrant: true);
        $write = self::createTool(name: ExampleTool::WRITE, writeTool: true, explicitGrant: false);

        yield 'with connectWithWriteTools' => [UserFixtures::TOKEN_MANAGER_ID, [$read, $explicitRead, $write]];
        yield 'without connectWithWriteTools' => [UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, [$read, $explicitRead]];
        yield 'super admin' => [
            UserFixtures::SUPER_ADMIN_ID,
            [
                $read,
                $explicitRead,
                self::createTool(name: ExampleTool::RESTRICTED_READ, writeTool: false, explicitGrant: false),
                $write,
                self::createTool(name: ExampleTool::RESTRICTED_WRITE, writeTool: true, explicitGrant: false),
            ],
        ];
    }

    public function testGetToolsWithoutPermissionIsForbidden(): void
    {
        $this->loginUser(UserFixtures::WITHOUT_PERMISSIONS_ID);

        $this->requestJson(Request::METHOD_GET, self::TOOLS_URI);

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
    }

    #[DataProvider('tokenDataProvider')]
    public function testTokenGetsNoToolsAndManagesNoConnections(bool $personalAccessToken, int $userId): void
    {
        $grantId = $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->grantManagePermission($userId);
        $token = $personalAccessToken
            ? $this->createToken($userId)->token
            : $this->runAuthorizationFlow($userId)->accessToken;
        $this->sendBearerToken($token);

        $this->requestJson(Request::METHOD_GET, self::TOKEN_API_PREFIX . self::TOOLS_URI);
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);

        $this->requestJson(Request::METHOD_GET, self::TOKEN_API_PREFIX . sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);

        $this->requestJson(Request::METHOD_PATCH, self::TOKEN_API_PREFIX . sprintf(self::REVOKE_URI_FORMAT, $grantId));
        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
        self::assertNull($this->getStoredGrant($grantId)->getRevokedAt());
    }

    /**
     * @return iterable<string, array{bool, int}>
     */
    public static function tokenDataProvider(): iterable
    {
        yield 'personal access token of a user with the permission' => [true, UserFixtures::TOKEN_MANAGER_ID];
        yield 'personal access token of a super admin' => [true, UserFixtures::SUPER_ADMIN_ID];
        yield 'OAuth access token of a user with the permission' => [false, UserFixtures::TOKEN_MANAGER_ID];
        yield 'OAuth access token of a super admin' => [false, UserFixtures::SUPER_ADMIN_ID];
    }

    /**
     * @return array{name: string, writeTool: bool, category: string, explicitGrant: bool}
     */
    private static function createTool(string $name, bool $writeTool, bool $explicitGrant): array
    {
        return ['name' => $name, 'writeTool' => $writeTool, 'category' => ExampleTool::CATEGORY, 'explicitGrant' => $explicitGrant];
    }

    private function grantManagePermission(int $userId): void
    {
        if (UserFixtures::SUPER_ADMIN_ID === $userId) {
            return;
        }
        $this->replaceOwnPermissions($userId, [
            McpPermission::MCP_CONNECT => Grant::ALLOW,
            McpPermission::MCP_MANAGE_CONNECTIONS => Grant::ALLOW,
        ]);
    }

    private function createGrantId(int $userId): int
    {
        $tokens = $this->runAuthorizationFlow($userId);
        $this->logout();

        return (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
    }
}
