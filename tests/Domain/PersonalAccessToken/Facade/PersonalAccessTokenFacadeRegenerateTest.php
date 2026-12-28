<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Exception\PersonalAccessTokenRefusedException;
use AnzuSystems\AuthBundle\Model\Enum\PersonalAccessTokenRefusalReason;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;

final class PersonalAccessTokenFacadeRegenerateTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;
    use LogAssertionsTrait;

    private const string ALLOWED_NETWORK = '192.0.2.0/24';
    private const string IN_THREE_DAYS = '+3 days';
    private const string IN_TWO_MONTHS = '+2 months';
    private const int GRACE_DAYS = 7;
    private const int MAX_ACTIVE = 2;
    private const int TIME_TOLERANCE_SECONDS = 60;

    /**
     * @param array<string, DateTimeImmutable|null> $columns of the old token
     */
    #[DataProvider('regenerateDataProvider')]
    public function testRegenerate(array $columns, int $graceDays, string $expectedOldEnd, ?string $expectedNewEnd, bool $isRevoked): void
    {
        $oldToken = $this->createExtToken($columns);
        $oldTokenId = (int) $oldToken->getId();
        $connection = $oldToken->getMcpConnection();
        $this->createAlert(connection: $connection, channel: ApiLogChannel::Ext);

        $newTokenId = (int) $this->regenerate($oldToken, $graceDays)->getId();

        $oldToken = $this->getStoredToken($oldTokenId);
        self::assertTrue($oldToken->isReplaced());
        self::assertSame($isRevoked, $oldToken->isRevoked());
        $this->assertEndsAt(expectedEnd: $expectedOldEnd, personalAccessToken: $oldToken);
        self::assertSame(
            $isRevoked ? [[ApiLogConnectionOperation::Revoked->value, [McpConnectionRevocationCause::PARAM_BY_USER_ID => UserFixtures::SUPER_ADMIN_ID]]] : [],
            array_map(
                static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS]],
                $this->getRevocationRecords(),
            ),
        );
        self::assertSame($isRevoked ? ApiAlertStatus::Resolved : ApiAlertStatus::Open, $this->findAlert($connection)->getStatus());

        $newToken = $this->getStoredToken($newTokenId);
        self::assertTrue($newToken->isActive());
        $this->assertEndsAt(expectedEnd: $expectedNewEnd, personalAccessToken: $newToken);
        self::assertSame(ApiLogChannel::Ext, $newToken->getChannel());
        self::assertSame(self::TOKEN_NAME, $newToken->getName());
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $newToken->getUser()->getId());
        self::assertSame([self::ALLOWED_NETWORK], $newToken->getAllowedIps());
        self::assertSame([ExampleTool::READ], $newToken->getReadTools());
        self::assertSame([ExampleTool::EXPLICIT_READ], $newToken->getExplicitReadTools());
        self::assertSame([ExampleTool::WRITE], $newToken->getWriteTools());
    }

    /**
     * @return iterable<string, array{
     *     columns: array<string, DateTimeImmutable|null>,
     *     graceDays: int,
     *     expectedOldEnd: string,
     *     expectedNewEnd: string|null,
     *     isRevoked: bool,
     * }>
     */
    public static function regenerateDataProvider(): iterable
    {
        $endingInThreeDays = [
            McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_CREATED_AT => new DateTimeImmutable('-58 days'),
            McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => new DateTimeImmutable(self::IN_THREE_DAYS),
        ];

        yield 'ends before the grace period' => [
            'columns' => $endingInThreeDays,
            'graceDays' => self::GRACE_DAYS,
            'expectedOldEnd' => self::IN_THREE_DAYS,
            'expectedNewEnd' => self::IN_TWO_MONTHS,
            'isRevoked' => false,
        ];
        yield 'never expires' => [
            'columns' => [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => null],
            'graceDays' => self::GRACE_DAYS,
            'expectedOldEnd' => '+7 days',
            'expectedNewEnd' => null,
            'isRevoked' => false,
        ];
        yield 'without a grace period' => [
            'columns' => $endingInThreeDays,
            'graceDays' => 0,
            'expectedOldEnd' => 'now',
            'expectedNewEnd' => self::IN_TWO_MONTHS,
            'isRevoked' => true,
        ];
    }

    /**
     * @param list<string> $columns
     */
    #[DataProvider('refusedTokenDataProvider')]
    public function testRevokedOrReplacedTokenIsRefused(array $columns, bool $isChangedMeanwhile, PersonalAccessTokenRefusalReason $expectedReason): void
    {
        $personalAccessToken = $this->createExtToken();
        $this->stampToken(
            tokenId: (int) $personalAccessToken->getId(),
            columns: array_fill_keys($columns, new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)),
        );
        if (false === $isChangedMeanwhile) {
            $this->getEntityManager()->refresh($personalAccessToken);
        }

        $this->assertRegenerationRefused($personalAccessToken, $expectedReason);
    }

    /**
     * @return iterable<string, array{columns: list<string>, isChangedMeanwhile: bool, expectedReason: PersonalAccessTokenRefusalReason}>
     */
    public static function refusedTokenDataProvider(): iterable
    {
        $revoked = [
            'columns' => [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT],
            'expectedReason' => PersonalAccessTokenRefusalReason::Revoked,
        ];
        $replaced = [
            'columns' => [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REPLACED_AT],
            'expectedReason' => PersonalAccessTokenRefusalReason::Replaced,
        ];

        yield 'revoked' => [...$revoked, 'isChangedMeanwhile' => false];
        yield 'revoked by another request' => [...$revoked, 'isChangedMeanwhile' => true];
        yield 'replaced' => [...$replaced, 'isChangedMeanwhile' => false];
        yield 'replaced by another request' => [...$replaced, 'isChangedMeanwhile' => true];
        yield 'replaced without a grace period by another request' => [
            'columns' => [...$replaced['columns'], ...$revoked['columns']],
            'isChangedMeanwhile' => true,
            'expectedReason' => PersonalAccessTokenRefusalReason::Replaced,
        ];
    }

    public function testActiveLimitAppliesOnlyToAnExpiredToken(): void
    {
        $expiredToken = $this->createExtToken([
            McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO),
        ]);
        $this->createExtToken();
        $activeToken = $this->createExtToken();

        $this->assertRegenerationRefused($expiredToken, PersonalAccessTokenRefusalReason::ActiveLimit);

        self::assertTrue($this->regenerate($activeToken)->isActive());
    }

    private function assertRegenerationRefused(AbstractPersonalAccessToken $personalAccessToken, PersonalAccessTokenRefusalReason $expectedReason): void
    {
        $tokenIds = $this->findTokenIds();

        try {
            $this->regenerate($personalAccessToken);
            self::fail('The regeneration was not refused.');
        } catch (PersonalAccessTokenRefusedException $exception) {
            self::assertSame($expectedReason, $exception->reason);
        }
        self::assertSame($tokenIds, $this->findTokenIds());
    }

    private function assertEndsAt(?string $expectedEnd, AbstractPersonalAccessToken $personalAccessToken): void
    {
        if (null === $expectedEnd) {
            self::assertNull($personalAccessToken->getExpiresAt());

            return;
        }
        self::assertEqualsWithDelta(new DateTimeImmutable($expectedEnd), $personalAccessToken->getExpiresAt(), self::TIME_TOLERANCE_SECONDS);
    }

    /**
     * @param array<string, DateTimeImmutable|null> $columns
     */
    private function createExtToken(array $columns = []): AbstractPersonalAccessToken
    {
        $personalAccessToken = $this->createToken(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            writeTools: [ExampleTool::WRITE],
            readTools: [ExampleTool::READ],
            explicitReadTools: [ExampleTool::EXPLICIT_READ],
            channel: ApiLogChannel::Ext,
            allowedIps: [self::ALLOWED_NETWORK],
        )->personalAccessToken;
        if (false === empty($columns)) {
            $this->stampToken(tokenId: (int) $personalAccessToken->getId(), columns: $columns);
            $this->getEntityManager()->refresh($personalAccessToken);
        }

        return $personalAccessToken;
    }

    /**
     * @return list<int>
     */
    private function findTokenIds(): array
    {
        return CollectionHelper::traversableToIds(
            self::getContainer()->get(PersonalAccessTokenRepository::class)->findByUser($this->getUser(UserFixtures::TOKEN_MANAGER_ID)),
        );
    }

    private function regenerate(AbstractPersonalAccessToken $personalAccessToken, int $graceDays = self::GRACE_DAYS): AbstractPersonalAccessToken
    {
        return self::getContainer()->get(PersonalAccessTokenFacade::class)->regenerate(
            personalAccessToken: $personalAccessToken,
            graceDays: $graceDays,
            by: $this->getUser(UserFixtures::SUPER_ADMIN_ID),
            maxActive: self::MAX_ACTIVE,
        )->personalAccessToken;
    }
}
