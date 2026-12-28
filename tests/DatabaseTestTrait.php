<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenCreateResult;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Tests\Data\Entity\User;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\Repository\UserRepository;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use LogicException;

trait DatabaseTestTrait
{
    protected const string TOKEN_NAME = 'Example token';

    protected function setUp(): void
    {
        parent::setUp();

        $this->getConnection()
            ->beginTransaction();
    }

    protected function tearDown(): void
    {
        $this->getConnection()
            ->rollBack();

        parent::tearDown();
    }

    /**
     * @param list<string> $writeTools
     * @param list<string>|null $readTools
     * @param list<string> $explicitReadTools
     * @param list<string> $allowedIps
     */
    protected function createToken(
        int $userId,
        array $writeTools = [],
        ?array $readTools = null,
        array $explicitReadTools = [],
        ?DateTimeImmutable $expiresAt = null,
        bool $neverExpires = false,
        ApiLogChannel $channel = ApiLogChannel::Mcp,
        array $allowedIps = [],
        ?int $maxActive = null,
    ): PersonalAccessTokenCreateResult {
        return self::getContainer()->get(PersonalAccessTokenFacade::class)->create(
            user: $this->getUser($userId),
            name: self::TOKEN_NAME,
            expiresAt: $expiresAt,
            neverExpires: $neverExpires,
            writeTools: $writeTools,
            readTools: $readTools,
            explicitReadTools: $explicitReadTools,
            channel: $channel,
            allowedIps: $allowedIps,
            maxActive: $maxActive,
        );
    }

    protected function getUser(int $userId): User
    {
        $user = self::getContainer()->get(UserRepository::class)->find($userId);
        if ($user instanceof User) {
            return $user;
        }

        throw new LogicException(sprintf('User "%d" does not exist, add it to the fixtures.', $userId));
    }

    protected function getStoredToken(int $tokenId): AbstractPersonalAccessToken
    {
        $this->getEntityManager()
            ->clear();
        $personalAccessToken = self::getContainer()->get(PersonalAccessTokenRepository::class)->find($tokenId);
        if ($personalAccessToken instanceof AbstractPersonalAccessToken) {
            return $personalAccessToken;
        }

        throw new LogicException(sprintf('Personal access token "%d" is not stored.', $tokenId));
    }

    /**
     * @param array<string, DateTimeImmutable|null> $columns
     */
    protected function stampToken(int $tokenId, array $columns): void
    {
        $this->getConnection()->update(
            table: McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_TABLE,
            data: $columns,
            criteria: ['id' => $tokenId],
            types: array_map(static fn (): string => Types::DATETIME_IMMUTABLE, $columns),
        );
    }

    protected function getEntityManager(): EntityManagerInterface
    {
        return self::getContainer()->get(EntityManagerInterface::class);
    }

    private function getConnection(): Connection
    {
        return self::getContainer()->get('doctrine.dbal.default_connection');
    }
}
