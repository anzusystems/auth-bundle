<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use DateTimeImmutable;

final class PersonalAccessTokenRevocationTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    public function testRepeatedRevocationIsRecordedOnce(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;

        $revokedAt = $this->getFacade()->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser())->getRevokedAt();
        $revokedAgainAt = $this->getFacade()->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser())->getRevokedAt();

        self::assertInstanceOf(DateTimeImmutable::class, $revokedAt);
        self::assertSame($revokedAt, $revokedAgainAt);
        self::assertEquals($revokedAt, $this->getStoredToken((int) $personalAccessToken->getId())->getRevokedAt());
        self::assertSame(
            [[ApiLogConnectionOperation::Revoked->value, [McpConnectionRevocationCause::PARAM_BY_USER_ID => null]]],
            array_map(
                static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS]],
                $this->getRevocationRecords(),
            ),
        );
    }

    private function getFacade(): PersonalAccessTokenFacade
    {
        return self::getContainer()->get(PersonalAccessTokenFacade::class);
    }
}
