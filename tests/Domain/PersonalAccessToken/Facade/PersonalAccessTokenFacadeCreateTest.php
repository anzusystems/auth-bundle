<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;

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
}
