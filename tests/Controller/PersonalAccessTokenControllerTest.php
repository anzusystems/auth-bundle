<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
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
    private const int UNKNOWN_TOKEN_ID = 999_999;

    #[DataProvider('managerDataProvider')]
    public function testGetListByUser(int $userId): void
    {
        $older = $this->createStampedToken([self::COLUMN_LAST_USED_AT => new DateTimeImmutable('-2 days')]);
        $newer = $this->createStampedToken([self::COLUMN_LAST_USED_AT => new DateTimeImmutable('-1 day')]);
        $neverExpiring = $this->createStampedToken([McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => null]);
        $this->createStampedToken([McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
        $this->createStampedToken([McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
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
        if (Response::HTTP_NOT_FOUND === $expectedStatus) {
            self::assertNull($this->getStoredToken($tokenId)->getRevokedAt());
            self::assertSame([], $records);

            return;
        }
        self::assertSame($tokenId, $response['id']);
        self::assertNotNull($this->getStoredToken($tokenId)->getRevokedAt());
        self::assertSame(
            [[
                ApiLog::FIELD_CREDENTIAL => $this->createCredentialRecord($result->personalAccessToken->getMcpConnection()),
                ApiLog::FIELD_PARAMS => [McpConnectionRevocationCause::PARAM_BY_USER_ID => UserFixtures::TOKEN_MANAGER_ID],
            ]],
            array_map(
                static fn (array $record): array => [
                    ApiLog::FIELD_CREDENTIAL => $record[ApiLog::FIELD_CREDENTIAL],
                    ApiLog::FIELD_PARAMS => $record[ApiLog::FIELD_PARAMS],
                ],
                $records,
            ),
        );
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
        $tokenId = $this->createStampedToken(columns: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => $revokedAt], userId: UserFixtures::TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $tokenId));

        self::assertResponseIsSuccessful();
        self::assertSame($revokedAt->getTimestamp(), $this->getStoredToken($tokenId)->getRevokedAt()?->getTimestamp());
        self::assertSame([], $this->getRevokedRecords());
    }

    public function testTokenManagesNoConnections(): void
    {
        $tokenId = (int) $this->createToken(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->personalAccessToken->getId();
        $this->grantManagePermission(UserFixtures::TOKEN_MANAGER_ID);
        $this->sendBearerToken($this->createToken(UserFixtures::TOKEN_MANAGER_ID)->token);

        $this->requestJson(Request::METHOD_GET, self::TOKEN_API_PREFIX . sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);

        $this->requestJson(Request::METHOD_PATCH, self::TOKEN_API_PREFIX . sprintf(self::REVOKE_URI_FORMAT, $tokenId));
        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
        self::assertNull($this->getStoredToken($tokenId)->getRevokedAt());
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
        return array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => ApiLogConnectionOperation::Revoked->value === $record[ApiLog::FIELD_OPERATION],
        ) |> array_values(...);
    }
}
