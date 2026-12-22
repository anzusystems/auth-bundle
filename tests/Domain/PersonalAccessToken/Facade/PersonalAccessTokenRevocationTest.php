<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use PHPUnit\Framework\Attributes\DataProvider;

final class PersonalAccessTokenRevocationTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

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
        yield 'from the console' => [
            'cause' => McpConnectionRevocationCause::createByUser(),
            'expectedOperation' => ApiLogConnectionOperation::Revoked,
            'expectedParams' => [McpConnectionRevocationCause::PARAM_BY_USER_ID => null],
        ];
        yield 'by a rule' => [
            'cause' => McpConnectionRevocationCause::createAuto(rule: TestCallVolumeRule::CODE, alertId: McpOAuthTestConfiguration::ALERT_ID),
            'expectedOperation' => ApiLogConnectionOperation::AutoRevoked,
            'expectedParams' => [
                McpConnectionRevocationCause::PARAM_RULE => TestCallVolumeRule::CODE,
                McpConnectionRevocationCause::PARAM_ALERT_ID => McpOAuthTestConfiguration::ALERT_ID,
            ],
        ];
    }

    public function testTokenRevokedMeanwhileIsNotRecordedAgain(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $revokedMeanwhileAt = new DateTimeImmutable(McpOAuthTestConfiguration::REVOKED_MEANWHILE_AT);
        $this->getEntityManager()->getConnection()->update(
            table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
            data: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => $revokedMeanwhileAt],
            criteria: ['id' => $personalAccessToken->getId()],
            types: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REVOKED_AT => Types::DATETIME_IMMUTABLE],
        );

        $this->getFacade()->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser());

        self::assertEquals($revokedMeanwhileAt, $personalAccessToken->getRevokedAt());
        self::assertSame([], $this->getRevocationRecords());
    }

    private function getFacade(): PersonalAccessTokenFacade
    {
        return self::getContainer()->get(PersonalAccessTokenFacade::class);
    }
}
