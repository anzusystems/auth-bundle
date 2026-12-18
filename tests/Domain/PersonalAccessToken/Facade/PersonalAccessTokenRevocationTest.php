<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use PHPUnit\Framework\Attributes\DataProvider;

final class PersonalAccessTokenRevocationTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    private const string RULE = 'TEST_CALLS';
    private const int ALERT_ID = 7;
    private const string REVOKED_MEANWHILE_AT = '2026-06-15 12:00:00';

    /**
     * @param array<string, mixed> $expectedParams
     */
    #[DataProvider('causeDataProvider')]
    public function testRepeatedRevocationIsRecordedOnce(
        McpConnectionRevocationCause $cause,
        ApiLogConnectionOperation $expectedOperation,
        array $expectedParams,
    ): void {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;

        $revokedAt = $this->getFacade()->revoke(personalAccessToken: $personalAccessToken, cause: $cause)->getRevokedAt();
        $revokedAgainAt = $this->getFacade()->revoke(personalAccessToken: $personalAccessToken, cause: $cause)->getRevokedAt();

        self::assertInstanceOf(DateTimeImmutable::class, $revokedAt);
        self::assertSame($revokedAt, $revokedAgainAt);
        self::assertEquals($revokedAt, $this->getStoredToken((int) $personalAccessToken->getId())->getRevokedAt());
        self::assertSame(
            [[$expectedOperation->value, $expectedParams]],
            array_map(
                static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS]],
                $this->getRevocationRecords(),
            ),
        );
    }

    /**
     * @return iterable<string, array{cause: McpConnectionRevocationCause, expectedOperation: ApiLogConnectionOperation, expectedParams: array<string, mixed>}>
     */
    public static function causeDataProvider(): iterable
    {
        yield 'by a user' => [
            'cause' => McpConnectionRevocationCause::createByUser(),
            'expectedOperation' => ApiLogConnectionOperation::Revoked,
            'expectedParams' => ['byUserId' => null],
        ];
        yield 'by a rule' => [
            'cause' => McpConnectionRevocationCause::createAuto(rule: self::RULE, alertId: self::ALERT_ID),
            'expectedOperation' => ApiLogConnectionOperation::AutoRevoked,
            'expectedParams' => ['rule' => self::RULE, 'alertId' => self::ALERT_ID],
        ];
    }

    public function testTokenRevokedMeanwhileIsNotRecordedAgain(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $revokedMeanwhileAt = new DateTimeImmutable(self::REVOKED_MEANWHILE_AT);
        $this->getEntityManager()->getConnection()->update(
            table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
            data: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => $revokedMeanwhileAt],
            criteria: ['id' => $personalAccessToken->getId()],
            types: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => Types::DATETIME_IMMUTABLE],
        );

        $this->getFacade()->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser());

        self::assertSame(self::REVOKED_MEANWHILE_AT, $personalAccessToken->getRevokedAt()?->format('Y-m-d H:i:s'));
        self::assertSame([], $this->getRevocationRecords());
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function getRevocationRecords(): array
    {
        return array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => ApiLogConnectionOperation::Created->value !== $record[ApiLog::FIELD_OPERATION],
        ) |> array_values(...);
    }

    private function getFacade(): PersonalAccessTokenFacade
    {
        return self::getContainer()->get(PersonalAccessTokenFacade::class);
    }
}
