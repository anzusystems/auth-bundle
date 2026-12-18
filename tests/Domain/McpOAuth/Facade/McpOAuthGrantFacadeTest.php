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
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;

final class McpOAuthGrantFacadeTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    private const string RULE = 'TEST_CALLS';
    private const int ALERT_ID = 7;
    private const string SOURCE = 'example-paste';
    private const string URL = 'https://paste.example.com/1';
    private const string REVOKED_MEANWHILE_AT = '2026-06-15 12:00:00';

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
        $this->getDbalConnection()->update(
            table: McpOAuthTestConfiguration::GRANT_TABLE,
            data: [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(self::REVOKED_MEANWHILE_AT)],
            criteria: ['id' => $grant->getId()],
            types: [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => Types::DATETIME_IMMUTABLE],
        );

        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createByUser());

        self::assertSame(self::REVOKED_MEANWHILE_AT, $grant->getRevokedAt()?->format('Y-m-d H:i:s'));
        self::assertSame([], $this->getRevocationRecords());
    }

    public function testRevokeAutomatically(): void
    {
        $grant = $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);

        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createAuto(rule: self::RULE, alertId: self::ALERT_ID));
        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createAuto(rule: self::RULE, alertId: self::ALERT_ID));

        $this->assertConnectionRecordedOnce(
            grant: $grant,
            operation: ApiLogConnectionOperation::AutoRevoked,
            params: ['rule' => self::RULE, 'alertId' => self::ALERT_ID],
        );
    }

    public function testRevokeLeaked(): void
    {
        $grant = $this->createGrant(UserFixtures::TOKEN_MANAGER_ID);
        $leak = new McpTokenLeak(origin: McpLeakedTokenOrigin::Public, tokenKind: McpTokenKind::RefreshToken, source: self::SOURCE, url: self::URL);

        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createLeak($leak));
        $this->getFacade()->revoke(grant: $grant, cause: McpConnectionRevocationCause::createLeak($leak));

        $this->assertConnectionRecordedOnce(
            grant: $grant,
            operation: ApiLogConnectionOperation::LeakRevoked,
            params: [
                'origin' => McpLeakedTokenOrigin::Public->value,
                'source' => self::SOURCE,
                'url' => self::URL,
                'tokenKind' => McpTokenKind::RefreshToken->value,
            ],
        );
    }

    /**
     * @param array<string, mixed> $params
     */
    private function assertConnectionRecordedOnce(AbstractMcpOAuthGrant $grant, ApiLogConnectionOperation $operation, array $params): void
    {
        self::assertNotNull($grant->getRevokedAt());
        self::assertSame(
            [[$operation->value, $params, $this->createCredentialRecord($grant->getMcpConnection())]],
            array_map(
                static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS], $record[ApiLog::FIELD_CREDENTIAL]],
                $this->getRevocationRecords(),
            ),
        );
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
