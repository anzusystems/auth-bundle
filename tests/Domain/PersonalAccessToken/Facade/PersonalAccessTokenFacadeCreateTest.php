<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Exception\ValidationException;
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

    public function testCreateTrimsTheName(): void
    {
        $personalAccessToken = $this->createNamedToken('  ' . self::TOKEN_NAME . "\n");

        self::assertSame(self::TOKEN_NAME, $personalAccessToken->getName());
        self::assertSame(self::TOKEN_NAME, $this->getStoredToken((int) $personalAccessToken->getId())->getName());
    }

    public function testCreateRefusesABlankName(): void
    {
        try {
            $this->createNamedToken('   ');
            self::fail('A blank name must be refused.');
        } catch (ValidationException $exception) {
            self::assertSame(['name' => [ValidationException::ERROR_FIELD_EMPTY]], $exception->getFormattedErrors());
        }
    }

    private function createNamedToken(string $name): AbstractPersonalAccessToken
    {
        return self::getContainer()->get(PersonalAccessTokenFacade::class)
            ->create(user: $this->getUser(UserFixtures::TOKEN_MANAGER_ID), name: $name)
            ->personalAccessToken;
    }
}
