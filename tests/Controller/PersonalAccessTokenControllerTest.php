<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use AnzuSystems\Contracts\Security\Grant;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class PersonalAccessTokenControllerTest extends AbstractControllerTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string URI = '/personal-access-token';
    private const string USER_URI_FORMAT = self::URI . '/user/%d';
    private const string REVOKE_URI_FORMAT = self::URI . '/%d/revoke';
    private const string COLUMN_LAST_USED_AT = 'last_used_at';
    private const string COLUMN_EXPIRES_AT = 'expires_at';
    private const string COLUMN_REVOKED_AT = 'revoked_at';
    private const string PARAM_BY_USER_ID = 'byUserId';
    private const int UNKNOWN_TOKEN_ID = 999_999;

    #[DataProvider('managerDataProvider')]
    public function testGetListByUser(int $userId): void
    {
        $older = $this->createStampedToken([self::COLUMN_LAST_USED_AT => new DateTimeImmutable('-2 days')]);
        $newer = $this->createStampedToken([self::COLUMN_LAST_USED_AT => new DateTimeImmutable('-1 day')]);
        $neverExpiring = $this->createStampedToken([self::COLUMN_EXPIRES_AT => null]);
        $this->createStampedToken([self::COLUMN_REVOKED_AT => new DateTimeImmutable('-1 hour')]);
        $this->createStampedToken([self::COLUMN_EXPIRES_AT => new DateTimeImmutable('-1 hour')]);
        $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $this->grantManagePermission($userId);
        $this->loginUser($userId);

        $response = $this->requestJson(Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));

        self::assertResponseIsSuccessful();
        self::assertSame([$newer, $older, $neverExpiring], array_column($response, 'id'));
        foreach ($response as $personalAccessToken) {
            self::assertIsArray($personalAccessToken);
            self::assertArrayNotHasKey('tokenHash', $personalAccessToken);
            self::assertArrayNotHasKey('selector', $personalAccessToken);
        }
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function managerDataProvider(): iterable
    {
        yield 'user with the permission' => [UserFixtures::TOKEN_MANAGER_ID];
        yield 'super admin' => [UserFixtures::SUPER_ADMIN_ID];
    }

    public function testGetListByUserWithoutPermission(): void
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
        yield 'get_list_by_user' => [Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::TOKEN_MANAGER_ID)];
        yield 'revoke' => [Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, self::UNKNOWN_TOKEN_ID)];
    }

    #[DataProvider('revokeDataProvider')]
    public function testRevoke(int $ownerId, bool $managePermission, int $expectedStatus): void
    {
        $result = $this->createToken($ownerId);
        $tokenId = (int) $result->personalAccessToken->getId();
        if ($managePermission) {
            $this->grantManagePermission(UserFixtures::TOKEN_MANAGER_ID);
        }
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $tokenId));

        self::assertResponseStatusCodeSame($expectedStatus);
        $records = $this->getRevokedRecords();
        $events = $this->getRecordedEvents(McpConnectionRevokedEvent::class);
        if (Response::HTTP_NOT_FOUND === $expectedStatus) {
            self::assertNull($this->getStoredToken($tokenId)->getRevokedAt());
            self::assertSame([], $records);
            self::assertSame([], $events);

            return;
        }
        self::assertSame($tokenId, $response['id']);
        self::assertNotNull($this->getStoredToken($tokenId)->getRevokedAt());
        self::assertSame(
            [[
                ApiLog::FIELD_CREDENTIAL => $this->createCredentialRecord($result->personalAccessToken->getMcpConnection()),
                ApiLog::FIELD_PARAMS => [self::PARAM_BY_USER_ID => UserFixtures::TOKEN_MANAGER_ID],
            ]],
            array_map(
                static fn (array $record): array => [
                    ApiLog::FIELD_CREDENTIAL => $record[ApiLog::FIELD_CREDENTIAL],
                    ApiLog::FIELD_PARAMS => $record[ApiLog::FIELD_PARAMS],
                ],
                $records,
            ),
        );
        self::assertCount(1, $events);
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $events[0]->revocation->byUserId);
        self::assertSame(ApiLogConnectionOperation::Revoked, $events[0]->revocation->operation);
    }

    /**
     * @return iterable<string, array{ownerId: int, managePermission: bool, expectedStatus: int}>
     */
    public static function revokeDataProvider(): iterable
    {
        yield 'own token without the permission' => [
            'ownerId' => UserFixtures::TOKEN_MANAGER_ID,
            'managePermission' => false,
            'expectedStatus' => Response::HTTP_OK,
        ];
        yield 'token of another user with the permission' => [
            'ownerId' => UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
            'managePermission' => true,
            'expectedStatus' => Response::HTTP_OK,
        ];
        yield 'token of another user without the permission' => [
            'ownerId' => UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
            'managePermission' => false,
            'expectedStatus' => Response::HTTP_NOT_FOUND,
        ];
    }

    public function testRevokeOfARevokedTokenReturnsItUnchanged(): void
    {
        $revokedAt = new DateTimeImmutable('-1 year');
        $tokenId = $this->createStampedToken(columns: [self::COLUMN_REVOKED_AT => $revokedAt], userId: UserFixtures::TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $tokenId));

        self::assertResponseIsSuccessful();
        self::assertSame($revokedAt->getTimestamp(), $this->getStoredToken($tokenId)->getRevokedAt()?->getTimestamp());
        self::assertSame([], $this->getRevokedRecords());
    }

    public function testTokenManagesNoConnections(): void
    {
        $this->grantManagePermission(UserFixtures::TOKEN_MANAGER_ID);
        $this->sendBearerToken($this->createToken(UserFixtures::TOKEN_MANAGER_ID)->token);

        $this->requestJson(Request::METHOD_GET, self::TOKEN_API_PREFIX . sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
    }

    /**
     * @param array<string, DateTimeImmutable|null> $columns
     */
    private function createStampedToken(array $columns, int $userId = UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID): int
    {
        $tokenId = (int) $this->createToken($userId)->personalAccessToken->getId();
        $this->getEntityManager()->getConnection()->update(
            table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
            data: $columns,
            criteria: ['id' => $tokenId],
            types: array_map(static fn (): string => Types::DATETIME_IMMUTABLE, $columns),
        );
        $this->getEntityManager()->clear();

        return $tokenId;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function getRevokedRecords(): array
    {
        return array_values(array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => ApiLogConnectionOperation::Revoked->value === $record[ApiLog::FIELD_OPERATION],
        ));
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
}
