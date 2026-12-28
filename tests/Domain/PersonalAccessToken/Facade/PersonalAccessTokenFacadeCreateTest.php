<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Exception\PersonalAccessTokenRefusedException;
use AnzuSystems\AuthBundle\Model\Enum\PersonalAccessTokenRefusalReason;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;

final class PersonalAccessTokenFacadeCreateTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    public function testCreateRecordsTheConnection(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;

        self::assertGreaterThan(0, $personalAccessToken->getId());
        self::assertSame(
            [[
                ApiLogConnectionOperation::Created->value,
                null,
                $this->createCredentialRecord($personalAccessToken->getMcpConnection()),
                UserFixtures::TOKEN_MANAGER_ID,
            ]],
            array_map(
                static fn (array $record): array => [
                    $record[ApiLog::FIELD_OPERATION],
                    $record[ApiLog::FIELD_PARAMS],
                    $record[ApiLog::FIELD_CREDENTIAL],
                    $record[ApiLog::FIELD_USER_ID],
                ],
                $this->getSentApiLogRecords(ApiLogEvent::Connection),
            ),
        );
    }

    /**
     * @param list<string> $allowedIps
     * @param array<string, list<string>> $expectedErrors
     */
    #[DataProvider('invalidAllowedIpsDataProvider')]
    public function testInvalidAllowedIpsAreRefused(array $allowedIps, array $expectedErrors): void
    {
        try {
            $this->createToken(userId: UserFixtures::TOKEN_MANAGER_ID, channel: ApiLogChannel::Ext, allowedIps: $allowedIps);
            self::fail('The addresses were not refused.');
        } catch (ValidationException $exception) {
            self::assertSame($expectedErrors, $exception->getFormattedErrors());
        }
    }

    /**
     * @return iterable<string, array{allowedIps: list<string>, expectedErrors: array<string, list<string>>}>
     */
    public static function invalidAllowedIpsDataProvider(): iterable
    {
        yield 'an invalid and an empty address' => [
            'allowedIps' => ['192.0.2.0/24', '192.0.2.0/33', ' ', '2001:db8::1'],
            'expectedErrors' => [
                'allowedIps[1]' => [ValidationException::ERROR_FIELD_INVALID],
                'allowedIps[2]' => [ValidationException::ERROR_FIELD_INVALID],
            ],
        ];
        yield 'too many addresses' => [
            'allowedIps' => array_map(static fn (int $index): string => sprintf('192.0.2.%d', $index), range(1, 21)),
            'expectedErrors' => ['allowedIps' => [ValidationException::ERROR_FIELD_RANGE_MAX]],
        ];
    }

    /**
     * @param array<string, DateTimeImmutable> $columns
     */
    #[DataProvider('activeLimitDataProvider')]
    public function testActiveLimit(ApiLogChannel $existingChannel, array $columns, bool $isRefused): void
    {
        $existingToken = $this->createToken(userId: UserFixtures::TOKEN_MANAGER_ID, channel: $existingChannel)->personalAccessToken;
        if (false === empty($columns)) {
            $this->stampToken(tokenId: (int) $existingToken->getId(), columns: $columns);
        }
        $this->getEntityManager()->clear();
        $refusalReason = null;

        try {
            $this->createToken(userId: UserFixtures::TOKEN_MANAGER_ID, channel: ApiLogChannel::Ext, maxActive: 1);
        } catch (PersonalAccessTokenRefusedException $exception) {
            $refusalReason = $exception->reason;
        }

        self::assertSame($isRefused ? PersonalAccessTokenRefusalReason::ActiveLimit : null, $refusalReason);
    }

    /**
     * @return iterable<string, array{existingChannel: ApiLogChannel, columns: array<string, DateTimeImmutable>, isRefused: bool}>
     */
    public static function activeLimitDataProvider(): iterable
    {
        $oneHourAgo = new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO);

        yield 'active' => ['existingChannel' => ApiLogChannel::Ext, 'columns' => [], 'isRefused' => true];
        yield 'replaced and still working' => [
            'existingChannel' => ApiLogChannel::Ext,
            'columns' => [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REPLACED_AT => $oneHourAgo],
            'isRefused' => false,
        ];
        yield 'expired' => [
            'existingChannel' => ApiLogChannel::Ext,
            'columns' => [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_EXPIRES_AT => $oneHourAgo],
            'isRefused' => false,
        ];
        yield 'another channel' => ['existingChannel' => ApiLogChannel::Mcp, 'columns' => [], 'isRefused' => false];
    }
}
