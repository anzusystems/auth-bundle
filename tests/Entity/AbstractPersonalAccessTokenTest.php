<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Entity;

use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Tests\Data\Entity\PersonalAccessToken;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

final class AbstractPersonalAccessTokenTest extends TestCase
{
    public function testNewTokenIsNotRevokedIsReadOnlyAndHasDefaultExpiry(): void
    {
        $personalAccessToken = new PersonalAccessToken();

        self::assertFalse($personalAccessToken->isRevoked());
        self::assertSame([], $personalAccessToken->getWriteTools());
        self::assertNull($personalAccessToken->getReadTools());
        self::assertSame([], $personalAccessToken->getExplicitReadTools());
        self::assertGreaterThan(new DateTimeImmutable('+1 month'), $personalAccessToken->getExpiresAt());
        self::assertLessThanOrEqual(new DateTimeImmutable(AbstractPersonalAccessToken::MAX_EXPIRES_AT_DATE), $personalAccessToken->getExpiresAt());
    }

    public function testRevokedAtMarksTokenAsRevoked(): void
    {
        $personalAccessToken = new PersonalAccessToken();
        $personalAccessToken->setRevokedAt(new DateTimeImmutable());

        self::assertTrue($personalAccessToken->isRevoked());
    }
}
