<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthGrantFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;

final class McpOAuthGrantFacadeTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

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
