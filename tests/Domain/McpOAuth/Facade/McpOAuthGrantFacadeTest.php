<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthGrantFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use PHPUnit\Framework\Attributes\DataProvider;

final class McpOAuthGrantFacadeTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    private const string SOURCE = 'example-paste';
    private const string URL = 'https://paste.example.com/1';

    protected function setUp(): void
    {
        parent::setUp();

        $this->getEntityManager()->clear();
    }

    public function testDeleteByUserDeletesOnlyTheGrantsOfTheUser(): void
    {
        $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);
        $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);
        $otherGrant = $this->createGrant(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);

        $this->getUser(UserFixtures::TOKEN_MANAGER_ID) |> $this->getFacade()->deleteByUser(...);

        $this->getEntityManager()->clear();
        self::assertCount(0, $this->getUser(UserFixtures::TOKEN_MANAGER_ID) |> $this->getRepository()->findAllByUser(...));
        self::assertSame(
            [$otherGrant->getId()],
            $this->getUser(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)
                |> $this->getRepository()->findAllByUser(...)
                |> CollectionHelper::traversableToIds(...),
        );
    }

    public function testRevokeKeepsTheTimeOfARevokedGrant(): void
    {
        $grant = $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);
        $revokedAt = new DateTimeImmutable('-1 year');
        $grant->setRevokedAt($revokedAt);

        $revokedGrant = $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createByUser());

        self::assertSame($revokedAt, $revokedGrant->getRevokedAt());
    }

    public function testRevokeSucceedsAfterARefreshRotatedTheGrantMeanwhile(): void
    {
        $grant = $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);
        $grantId = (int) $grant->getId();
        $rotatedVersion = $grant->getLockingVersion() + 1;
        $this->getDbalConnection()->update(
            table: McpOAuthTestConfiguration::GRANT_TABLE,
            data: [McpOAuthTestConfiguration::GRANT_COLUMN_LOCKING_VERSION => $rotatedVersion],
            criteria: ['id' => $grantId],
        );

        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createByUser());

        $this->getEntityManager()->clear();
        $storedGrant = $this->getRepository()->find($grantId);
        self::assertInstanceOf(AbstractMcpOAuthGrant::class, $storedGrant);
        self::assertNotNull($storedGrant->getRevokedAt());
        self::assertSame($rotatedVersion + 1, $storedGrant->getLockingVersion());
    }

    public function testGrantRevokedMeanwhileIsNotRecordedAgain(): void
    {
        $grant = $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);
        $revokedMeanwhileAt = new DateTimeImmutable(McpOAuthTestConfiguration::REVOKED_MEANWHILE_AT);
        $this->getDbalConnection()->update(
            table: McpOAuthTestConfiguration::GRANT_TABLE,
            data: [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => $revokedMeanwhileAt],
            criteria: ['id' => $grant->getId()],
            types: [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => Types::DATETIME_IMMUTABLE],
        );

        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createByUser());

        self::assertEquals($revokedMeanwhileAt, $grant->getRevokedAt());
        self::assertSame([], $this->getRevocationRecords());
    }

    /**
     * @param array<string, mixed> $expectedParams
     */
    #[DataProvider('causeDataProvider')]
    public function testRepeatedRevocationIsRecordedOnce(
        McpConnectionRevocationCause $cause,
        ApiLogConnectionOperation $expectedOperation,
        array $expectedParams,
    ): void {
        $grant = $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);

        $this->getFacade()->revoke(grant: $grant, cause: $cause);
        $this->getFacade()->revoke(grant: $grant, cause: $cause);

        self::assertNotNull($grant->getRevokedAt());
        self::assertSame(
            [[$expectedOperation->value, $expectedParams, $this->createCredentialRecord($grant->getMcpConnection())]],
            array_map(
                static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS], $record[ApiLog::FIELD_CREDENTIAL]],
                $this->getRevocationRecords(),
            ),
        );
    }

    /**
     * @return iterable<string, array{cause: McpConnectionRevocationCause, expectedOperation: ApiLogConnectionOperation, expectedParams: array<string, mixed>}>
     */
    public static function causeDataProvider(): iterable
    {
        yield 'by a rule' => [
            'cause' => McpConnectionRevocationCause::createAuto(rule: TestCallVolumeRule::CODE, alertId: McpOAuthTestConfiguration::ALERT_ID),
            'expectedOperation' => ApiLogConnectionOperation::AutoRevoked,
            'expectedParams' => [
                McpConnectionRevocationCause::PARAM_RULE => TestCallVolumeRule::CODE,
                McpConnectionRevocationCause::PARAM_ALERT_ID => McpOAuthTestConfiguration::ALERT_ID,
            ],
        ];
        yield 'after a leak' => [
            'cause' => McpConnectionRevocationCause::createLeak(
                new McpTokenLeak(origin: McpLeakedTokenOrigin::Public, tokenKind: McpTokenKind::RefreshToken, source: self::SOURCE, url: self::URL),
            ),
            'expectedOperation' => ApiLogConnectionOperation::LeakRevoked,
            'expectedParams' => [
                McpTokenLeak::PARAM_ORIGIN => McpLeakedTokenOrigin::Public->value,
                McpTokenLeak::PARAM_SOURCE => self::SOURCE,
                McpTokenLeak::PARAM_URL => self::URL,
                McpTokenLeak::PARAM_TOKEN_KIND => McpTokenKind::RefreshToken->value,
            ],
        ];
    }

    private function createGrant(int $userId): AbstractMcpOAuthGrant
    {
        $user = $this->getUser($userId) |> self::getContainer()->get(CurrentAnzuUserProvider::class)->setCurrentUser(...);
        $grant = self::getContainer()->get(McpOAuthGrantFactory::class)->createFromCode(
            code: new McpOAuthCodeDto(
                clientId: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
                clientName: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME,
                redirectUri: McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI,
                codeChallenge: '',
                resource: McpOAuthTestConfiguration::RESOURCE,
                userId: $userId,
                tools: new McpOAuthConsentDto(),
            ),
            user: $user,
            selector: random_bytes(McpTokenUtil::SELECTOR_BYTES) |> bin2hex(...),
            refreshTokenHash: random_bytes(32) |> bin2hex(...),
            accessTokenHash: null,
        );

        return self::getContainer()->get(McpOAuthGrantManager::class)->create($grant);
    }

    private function getFacade(): McpOAuthGrantFacade
    {
        return self::getContainer()->get(McpOAuthGrantFacade::class);
    }

    private function getRepository(): McpOAuthGrantRepository
    {
        return self::getContainer()->get(McpOAuthGrantRepository::class);
    }

    private function getDbalConnection(): Connection
    {
        return self::getContainer()->get('doctrine.dbal.default_connection');
    }
}
