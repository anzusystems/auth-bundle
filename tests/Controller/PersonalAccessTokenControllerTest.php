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
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use DateTimeImmutable;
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

    public function testGetListByUser(): void
    {
        $older = $this->createStampedToken([self::COLUMN_LAST_USED_AT => new DateTimeImmutable('-2 days')]);
        $newer = $this->createStampedToken([self::COLUMN_LAST_USED_AT => new DateTimeImmutable('-1 day')]);
        $neverExpiring = $this->createStampedToken([McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => null]);
        $this->createStampedToken([McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
        $this->createStampedToken([McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)]);
        $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $this->createToken(userId: UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, channel: ApiLogChannel::Ext);
        $this->grantManagePermission(UserFixtures::TOKEN_MANAGER_ID);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));

        self::assertResponseIsSuccessful();
        self::assertSame([$newer, $older, $neverExpiring], array_column($response, 'id'));
        foreach ($response as $personalAccessToken) {
            self::assertIsArray($personalAccessToken);
            self::assertArrayNotHasKey('tokenHash', $personalAccessToken);
            self::assertArrayNotHasKey('selector', $personalAccessToken);
        }
    }

    public function testGetListByUserWithoutPermission(): void
    {
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_GET, sprintf(self::USER_URI_FORMAT, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
    }

    #[DataProvider('revokeDataProvider')]
    public function testRevoke(int $ownerId, bool $managePermission, int $expectedStatus, ApiLogChannel $channel = ApiLogChannel::Mcp): void
    {
        $result = $this->createToken(userId: $ownerId, channel: $channel);
        $tokenId = (int) $result->personalAccessToken->getId();
        if ($managePermission) {
            $this->grantManagePermission(UserFixtures::TOKEN_MANAGER_ID);
        }
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(Request::METHOD_PATCH, sprintf(self::REVOKE_URI_FORMAT, $tokenId));

        self::assertResponseStatusCodeSame($expectedStatus);
        $records = $this->getConnectionRecordsByOperation(ApiLogConnectionOperation::Revoked);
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
     * @return iterable<string, array{ownerId: int, managePermission: bool, expectedStatus: int, channel?: ApiLogChannel}>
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
        yield 'own ext token with the permission' => [
            'ownerId' => UserFixtures::TOKEN_MANAGER_ID,
            'managePermission' => true,
            'expectedStatus' => Response::HTTP_NOT_FOUND,
            'channel' => ApiLogChannel::Ext,
        ];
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
        $this->stampToken(tokenId: $tokenId, columns: $columns);
        $this->getEntityManager()->clear();

        return $tokenId;
    }
}
