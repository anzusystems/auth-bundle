<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingMcpOAuthGrantNotifier;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\Contracts\Security\Grant;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthGrantControllerTest extends AbstractControllerTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string URI = '/mcp-oauth-grant';
    private const string TOOLS_URI = self::URI . '/tools';
    private const string REVOKE_URI_FORMAT = self::URI . '/%d/revoke';
    private const string USER_URI_FORMAT = self::URI . '/user/%d';
    private const string UPDATE_TOOLS_URI_FORMAT = self::URI . '/%d/tools';
    private const int UNKNOWN_GRANT_ID = 999_999;
    private const string UNKNOWN_TOOL = 'example_unknown';
    private const string PARAM_BY_USER_ID = 'byUserId';

    public function testGetListReturnsOwnActiveGrants(): void
    {
        $olderGrantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $newerGrantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $this->stampGrant($olderGrantId, [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => new DateTimeImmutable('-2 days')]);
        $this->stampGrant($newerGrantId, [McpOAuthTestConfiguration::GRANT_COLUMN_LAST_USED_AT => new DateTimeImmutable('-1 day')]);
        $this->stampGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
        $this->stampGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
        $this->stampGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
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
        $this->assertRevokedBy(grantId: $grantId, userId: UserFixtures::TOKEN_MANAGER_ID);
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
        self::assertSame([], $this->getSentApiLogRecords(ApiLogEvent::Connection));
        self::assertSame([], $this->getRecordedEvents(McpConnectionRevokedEvent::class));
    }

    #[DataProvider('revokeNotFoundDataProvider')]
    public function testRevokeOfAnotherGrantIsNotFound(bool $unknownGrant): void
    {
        $grantId = $unknownGrant ? self::UNKNOWN_GRANT_ID : $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
        if (false === $unknownGrant) {
            self::assertNull($this->getStoredGrant($grantId)->getRevokedAt());
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function revokeNotFoundDataProvider(): iterable
    {
        yield 'grant of another user' => [false];
        yield 'unknown grant' => [true];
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
        $this->assertRevokedBy(grantId: $grantId, userId: $userId);
    }

    public function testRevokeClosesOpenAlerts(): void
    {
        $grantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $connection = $this->getStoredGrant($grantId)->getMcpConnection();
        $alertId = $this->createAlert(connection: $connection)->getId();
        $otherConnection = $this->getStoredGrant($this->createGrantId(UserFixtures::TOKEN_MANAGER_ID))->getMcpConnection();
        $otherAlertId = $this->createAlert(connection: $otherConnection)->getId();
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $grantId));

        self::assertResponseIsSuccessful();
        $alert = $this->findAlert($connection);
        self::assertSame($alertId, $alert->getId());
        self::assertSame(ApiAlertStatus::Resolved, $alert->getStatus());
        self::assertSame(ApiAlertResolution::Disconnected, $alert->getResolution());
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $alert->getResolvedBy()?->getId());
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $alert->getModifiedBy()->getId());
        $otherAlert = $this->findAlert($otherConnection);
        self::assertSame($otherAlertId, $otherAlert->getId());
        self::assertSame(ApiAlertStatus::Open, $otherAlert->getStatus());
    }

    #[DataProvider('managerDataProvider')]
    public function testGetListByUserReturnsActiveGrantsOfThatUser(int $userId): void
    {
        $grantId = $this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
        $this->stampGrant($this->createGrantId(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID), [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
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
        yield 'update_tools' => [Request::METHOD_PATCH, sprintf(self::UPDATE_TOOLS_URI_FORMAT, self::UNKNOWN_GRANT_ID)];
    }

    /**
     * @param array{readTools: list<string>|null, explicitReadTools: list<string>, writeTools: list<string>} $previousTools
     * @param array{readTools: list<string>|null, explicitReadTools: list<string>, writeTools: list<string>} $tools
     */
    #[DataProvider('updateToolsDataProvider')]
    public function testUpdateToolsOfOwnGrant(array $previousTools, array $tools): void
    {
        $grantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID, $this->createConsent($previousTools));
        $lockingVersion = $this->getStoredGrant($grantId)->getLockingVersion();
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(method: Request::METHOD_PATCH, uri: sprintf(self::UPDATE_TOOLS_URI_FORMAT, $grantId), payload: $tools);

        self::assertResponseIsSuccessful();
        self::assertSame($grantId, $response['id']);
        foreach ($tools as $field => $fieldTools) {
            self::assertSame($fieldTools, $response[$field]);
        }
        $grant = $this->getStoredGrant($grantId);
        self::assertSame($tools['readTools'], $grant->getReadTools());
        self::assertSame($tools['explicitReadTools'], $grant->getExplicitReadTools());
        self::assertSame($tools['writeTools'], $grant->getWriteTools());
        self::assertNull($grant->getRevokedAt());
        self::assertSame($lockingVersion, $grant->getLockingVersion());
        $this->assertAuditLogSent();
        $this->assertInfoLoggedOnce(McpOAuthGrantFacade::LOG_MESSAGE_TOOLS_UPDATED, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
            'previousReadTools' => $previousTools['readTools'],
            'previousExplicitReadTools' => $previousTools['explicitReadTools'],
            'previousWriteTools' => $previousTools['writeTools'],
            ...$tools,
        ]);
        self::assertSame([$grantId], self::getContainer()->get(RecordingMcpOAuthGrantNotifier::class)->createdGrantIds);
    }

    /**
     * @return iterable<string, array{array{readTools: list<string>|null, explicitReadTools: list<string>, writeTools: list<string>}, array{readTools: list<string>|null, explicitReadTools: list<string>, writeTools: list<string>}}>
     */
    public static function updateToolsDataProvider(): iterable
    {
        $allReadTools = ['readTools' => null, 'explicitReadTools' => [], 'writeTools' => []];
        $listedTools = ['readTools' => [ExampleTool::READ], 'explicitReadTools' => [ExampleTool::EXPLICIT_READ], 'writeTools' => [ExampleTool::WRITE]];

        yield 'every read tool to a list' => [$allReadTools, $listedTools];
        yield 'a list to every read tool' => [$listedTools, $allReadTools];
    }

    /**
     * @param array<string, DateTimeImmutable> $grantColumns
     */
    #[DataProvider('updateToolsNotFoundDataProvider')]
    public function testUpdateToolsOfAnotherOrInactiveGrantIsNotFound(int $ownerId, int $userId, bool $managePermission, array $grantColumns): void
    {
        $grantId = $this->createGrantId($ownerId);
        if (false === empty($grantColumns)) {
            $this->stampGrant($grantId, $grantColumns);
        }
        if ($managePermission) {
            $this->grantManagePermission($userId);
        }
        $this->loginUser($userId);

        $this->requestJson(
            method: Request::METHOD_PATCH,
            uri: sprintf(self::UPDATE_TOOLS_URI_FORMAT, $grantId),
            payload: ['readTools' => [ExampleTool::READ], 'explicitReadTools' => [], 'writeTools' => []],
        );

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
        self::assertNull($this->getStoredGrant($grantId)->getReadTools());
    }

    /**
     * @return iterable<string, array{int, int, bool, array<string, DateTimeImmutable>}>
     */
    public static function updateToolsNotFoundDataProvider(): iterable
    {
        yield 'grant of another user' => [UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, UserFixtures::TOKEN_MANAGER_ID, false, []];
        yield 'grant of another user with manageConnections' => [UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, UserFixtures::TOKEN_MANAGER_ID, true, []];
        yield 'grant of another user for a super admin' => [UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, UserFixtures::SUPER_ADMIN_ID, false, []];
        yield 'revoked grant' => [
            UserFixtures::TOKEN_MANAGER_ID,
            UserFixtures::TOKEN_MANAGER_ID,
            false,
            [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
        ];
        yield 'expired grant' => [
            UserFixtures::TOKEN_MANAGER_ID,
            UserFixtures::TOKEN_MANAGER_ID,
            false,
            [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
        ];
        yield 'grant whose refresh token expired' => [
            UserFixtures::TOKEN_MANAGER_ID,
            UserFixtures::TOKEN_MANAGER_ID,
            false,
            [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
        ];
    }

    /**
     * @param array<string, int>|null $permissions
     * @param list<string> $writeTools
     */
    #[DataProvider('updateToolsPermissionDataProvider')]
    public function testUpdateToolsPermissions(int $userId, ?array $permissions, array $writeTools, int $expectedStatusCode): void
    {
        $grantId = $this->createGrantId($userId);
        if (is_array($permissions)) {
            $this->replaceOwnPermissions($userId, $permissions);
        }
        $this->loginUser($userId);

        $this->requestJson(
            method: Request::METHOD_PATCH,
            uri: sprintf(self::UPDATE_TOOLS_URI_FORMAT, $grantId),
            payload: ['readTools' => [ExampleTool::READ], 'explicitReadTools' => [], 'writeTools' => $writeTools],
        );

        self::assertResponseStatusCodeSame($expectedStatusCode);
        $updated = Response::HTTP_OK === $expectedStatusCode;
        $grant = $this->getStoredGrant($grantId);
        self::assertSame($updated ? [ExampleTool::READ] : null, $grant->getReadTools());
        self::assertSame($updated ? $writeTools : [], $grant->getWriteTools());
    }

    /**
     * @return iterable<string, array{int, array<string, int>|null, list<string>, int}>
     */
    public static function updateToolsPermissionDataProvider(): iterable
    {
        yield 'denied' => [
            UserFixtures::TOKEN_MANAGER_ID,
            [McpPermission::MCP_CONNECT => Grant::DENY, ExampleTool::READ => Grant::ALLOW],
            [],
            Response::HTTP_FORBIDDEN,
        ];
        yield 'write tool without connectWithWriteTools' => [
            UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
            null,
            [ExampleTool::WRITE],
            Response::HTTP_FORBIDDEN,
        ];
        yield 'write tool with connectWithWriteTools' => [UserFixtures::TOKEN_MANAGER_ID, null, [ExampleTool::WRITE], Response::HTTP_OK];
        yield 'read tools without connectWithWriteTools' => [UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, null, [], Response::HTTP_OK];
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, list<string>> $expectedValidationErrors
     */
    #[DataProvider('updateToolsValidationDataProvider')]
    public function testUpdateToolsValidation(array $payload, array $expectedValidationErrors): void
    {
        $grantId = $this->createGrantId(UserFixtures::TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(method: Request::METHOD_PATCH, uri: sprintf(self::UPDATE_TOOLS_URI_FORMAT, $grantId), payload: $payload);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        $this->assertValidationErrors($response, $expectedValidationErrors);
        $grant = $this->getStoredGrant($grantId);
        self::assertNull($grant->getReadTools());
        self::assertSame([], $grant->getExplicitReadTools());
        self::assertSame([], $grant->getWriteTools());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, list<string>>}>
     */
    public static function updateToolsValidationDataProvider(): iterable
    {
        $invalid = [ValidationException::ERROR_FIELD_INVALID];

        yield 'unknown read tool' => [['readTools' => [self::UNKNOWN_TOOL]], ['readTools' => $invalid]];
        yield 'unknown explicit read tool' => [['explicitReadTools' => [self::UNKNOWN_TOOL]], ['explicitReadTools' => $invalid]];
        yield 'unknown write tool' => [['writeTools' => [self::UNKNOWN_TOOL]], ['writeTools' => $invalid]];
        yield 'read tool the user has no permission for' => [['readTools' => [ExampleTool::RESTRICTED_READ]], ['readTools' => $invalid]];
        yield 'explicit read tool listed twice' => [
            ['explicitReadTools' => [ExampleTool::EXPLICIT_READ, ExampleTool::EXPLICIT_READ]],
            ['explicitReadTools' => [ValidationException::ERROR_FIELD_UNIQUE]],
        ];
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

        $this->requestJson(
            method: Request::METHOD_PATCH,
            uri: self::TOKEN_API_PREFIX . sprintf(self::UPDATE_TOOLS_URI_FORMAT, $grantId),
            payload: ['readTools' => [ExampleTool::READ]],
        );
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        self::assertNull($this->getStoredGrant($grantId)->getReadTools());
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

    private function assertRevokedBy(int $grantId, int $userId): void
    {
        $connection = $this->getStoredGrant($grantId)->getMcpConnection();
        self::assertSame(
            [[ApiLogConnectionOperation::Revoked->value, [self::PARAM_BY_USER_ID => $userId], $this->createCredentialRecord($connection)]],
            array_map(
                static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS], $record[ApiLog::FIELD_CREDENTIAL]],
                $this->getSentApiLogRecords(ApiLogEvent::Connection),
            ),
        );
        $events = $this->getRecordedEvents(McpConnectionRevokedEvent::class);
        self::assertCount(1, $events);
        self::assertSame(ApiLogConnectionOperation::Revoked, $events[0]->revocation->operation);
        self::assertSame($userId, $events[0]->revocation->byUserId);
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

    /**
     * @param array{readTools: list<string>|null, explicitReadTools: list<string>, writeTools: list<string>} $tools
     */
    private function createConsent(array $tools): McpOAuthConsentDto
    {
        $consent = new McpOAuthConsentDto();
        $consent->readTools = $tools['readTools'];
        $consent->explicitReadTools = $tools['explicitReadTools'];
        $consent->writeTools = $tools['writeTools'];

        return $consent;
    }

    private function createGrantId(int $userId, McpOAuthConsentDto $consent = new McpOAuthConsentDto()): int
    {
        $tokens = $this->runAuthorizationFlow($userId, $consent);
        $this->logout();

        return (int) $this->findGrantByRefreshToken($tokens->refreshToken)->getId();
    }
}
