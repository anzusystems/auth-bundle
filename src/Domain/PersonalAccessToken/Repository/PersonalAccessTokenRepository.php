<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionDetail;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Repository\AbstractAnzuRepository;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\Common\Collections\Order;
use Doctrine\ORM\Query;
use Doctrine\Persistence\ManagerRegistry;

/**
 * @extends AbstractAnzuRepository<AbstractPersonalAccessToken>
 */
final class PersonalAccessTokenRepository extends AbstractAnzuRepository
{
    /**
     * @param class-string<AbstractPersonalAccessToken> $entityClass
     */
    public function __construct(
        ManagerRegistry $registry,
        private readonly string $entityClass,
    ) {
        parent::__construct($registry);
    }

    /**
     * @return Collection<int, AbstractPersonalAccessToken>
     */
    public function findAllActiveByUserId(int $userId, ApiLogChannel $channel, DateTimeImmutable $now): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('personalAccessToken')
                ->where('IDENTITY(personalAccessToken.user) = :userId')
                ->andWhere('personalAccessToken.channel = :channel')
                ->andWhere('personalAccessToken.revokedAt IS NULL')
                ->andWhere('personalAccessToken.expiresAt IS NULL OR personalAccessToken.expiresAt > :now')
                ->setParameter('userId', $userId)
                ->setParameter('channel', $channel)
                ->setParameter('now', $now)
                ->orderBy('personalAccessToken.lastUsedAt', Order::Descending->value)
                ->addOrderBy('personalAccessToken.id', Order::Descending->value)
                ->getQuery()
                ->setHint(Query::HINT_READ_ONLY, true)
                ->getResult()
        );
    }

    public function findOneByIdAndUser(int $id, AnzuUser $user): ?AbstractPersonalAccessToken
    {
        return $this->findOneBy([
            'id' => $id,
            'user' => $user,
        ]);
    }

    /**
     * @param list<int> $ids
     *
     * @return Collection<int, McpConnectionDetail>
     */
    public function findAllConnectionDetailsByIds(array $ids, DateTimeImmutable $now): Collection
    {
        if (empty($ids)) {
            return new ArrayCollection();
        }

        return new ArrayCollection(
            $this->createQueryBuilder('personalAccessToken')
                ->select('personalAccessToken.id AS id')
                ->addSelect('personalAccessToken.name AS name')
                ->addSelect('personalAccessToken.channel AS channel')
                ->addSelect('personalAccessToken.revokedAt AS revokedAt')
                ->addSelect('personalAccessToken.expiresAt AS expiresAt')
                ->addSelect('IDENTITY(personalAccessToken.user) AS userId')
                ->addSelect('user.roles AS roles')
                ->join('personalAccessToken.user', 'user')
                ->where('personalAccessToken.id IN (:ids)')
                ->setParameter('ids', $ids)
                ->getQuery()
                ->getArrayResult()
        )->map(static fn (array $row): McpConnectionDetail => new McpConnectionDetail(
            connection: new McpConnection(
                authMethod: McpAuthMethod::PersonalAccessToken,
                id: (int) $row['id'],
                clientId: null,
                clientName: (string) $row['name'],
                channel: $row['channel'],
            ),
            ownerId: (int) $row['userId'],
            ownerRoles: array_values($row['roles'] ?? []),
            revoked: $row['revokedAt'] instanceof DateTimeImmutable,
            expired: AbstractPersonalAccessToken::isExpiredAt(expiresAt: $row['expiresAt'], now: $now),
        ));
    }

    public function findOneBySelector(string $selector): ?AbstractPersonalAccessToken
    {
        return $this->createQueryBuilder('personalAccessToken')
            ->where('personalAccessToken.selector = :selector')
            ->setParameter('selector', $selector)
            ->getQuery()
            ->getOneOrNullResult();
    }

    public function findOneByTokenHash(string $tokenHash): ?AbstractPersonalAccessToken
    {
        return $this->createQueryBuilder('personalAccessToken')
            ->where('personalAccessToken.tokenHash = :tokenHash')
            ->setParameter('tokenHash', $tokenHash)
            ->getQuery()
            ->getOneOrNullResult();
    }

    /**
     * @return Collection<int, AbstractPersonalAccessToken>
     */
    public function findByUser(AnzuUser $user): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('personalAccessToken')
                ->where('personalAccessToken.user = :user')
                ->setParameter('user', $user)
                ->orderBy('personalAccessToken.id', Order::Descending->value)
                ->getQuery()
                ->getResult()
        );
    }

    /**
     * @return Collection<int, AbstractPersonalAccessToken>
     */
    public function findAllActiveExpiringBetween(DateTimeImmutable $from, DateTimeImmutable $until): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('personalAccessToken')
                ->where('personalAccessToken.revokedAt IS NULL')
                ->andWhere('personalAccessToken.replacedAt IS NULL')
                ->andWhere('personalAccessToken.expiresAt > :from')
                ->andWhere('personalAccessToken.expiresAt <= :until')
                ->setParameter('from', $from)
                ->setParameter('until', $until)
                ->getQuery()
                ->getResult()
        );
    }

    protected function getEntityClass(): string
    {
        return $this->entityClass;
    }
}
