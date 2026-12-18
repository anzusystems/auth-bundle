<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Repository;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionDetail;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Repository\AbstractAnzuRepository;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\Common\Collections\Order;
use Doctrine\Persistence\ManagerRegistry;

/**
 * @extends AbstractAnzuRepository<AbstractMcpOAuthGrant>
 */
final class McpOAuthGrantRepository extends AbstractAnzuRepository
{
    /**
     * @param class-string<AbstractMcpOAuthGrant> $entityClass
     */
    public function __construct(
        ManagerRegistry $registry,
        private readonly string $entityClass,
    ) {
        parent::__construct($registry);
    }

    /**
     * @return Collection<int, AbstractMcpOAuthGrant>
     */
    public function findAllActiveByUserId(int $userId, DateTimeImmutable $now): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('mcpOAuthGrant')
                ->where('IDENTITY(mcpOAuthGrant.user) = :userId')
                ->andWhere('mcpOAuthGrant.revokedAt IS NULL')
                ->andWhere('mcpOAuthGrant.expiresAt > :now')
                ->andWhere('mcpOAuthGrant.refreshTokenExpiresAt > :now')
                ->setParameter('userId', $userId)
                ->setParameter('now', $now)
                ->orderBy('mcpOAuthGrant.lastUsedAt', Order::Descending->value)
                ->addOrderBy('mcpOAuthGrant.id', Order::Descending->value)
                ->getQuery()
                ->getResult()
        );
    }

    /**
     * A connection whose refresh token ends sooner was not used for weeks and ends by itself before the window.
     *
     * @return Collection<int, AbstractMcpOAuthGrant>
     */
    public function findAllActiveExpiringBetween(DateTimeImmutable $from, DateTimeImmutable $until): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('mcpOAuthGrant')
                ->where('mcpOAuthGrant.revokedAt IS NULL')
                ->andWhere('mcpOAuthGrant.expiresAt > :from')
                ->andWhere('mcpOAuthGrant.expiresAt <= :until')
                ->andWhere('mcpOAuthGrant.refreshTokenExpiresAt >= mcpOAuthGrant.expiresAt')
                ->setParameter('from', $from)
                ->setParameter('until', $until)
                ->getQuery()
                ->getResult()
        );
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
            $this->createQueryBuilder('mcpOAuthGrant')
                ->select('mcpOAuthGrant.id AS id')
                ->addSelect('mcpOAuthGrant.clientId AS clientId')
                ->addSelect('mcpOAuthGrant.clientName AS clientName')
                ->addSelect('mcpOAuthGrant.revokedAt AS revokedAt')
                ->addSelect('mcpOAuthGrant.expiresAt AS expiresAt')
                ->addSelect('mcpOAuthGrant.refreshTokenExpiresAt AS refreshTokenExpiresAt')
                ->addSelect('mcpOAuthGrant.redirectUriLoopback AS redirectUriLoopback')
                ->addSelect('IDENTITY(mcpOAuthGrant.user) AS userId')
                ->addSelect('user.roles AS roles')
                ->join('mcpOAuthGrant.user', 'user')
                ->where('mcpOAuthGrant.id IN (:ids)')
                ->setParameter('ids', $ids)
                ->getQuery()
                ->getArrayResult()
        )->map(static fn (array $row): McpConnectionDetail => new McpConnectionDetail(
            connection: new McpConnection(
                authMethod: McpAuthMethod::OAuth,
                id: (int) $row['id'],
                clientId: (string) $row['clientId'],
                clientName: (string) $row['clientName'],
            ),
            ownerId: (int) $row['userId'],
            ownerRoles: array_values($row['roles'] ?? []),
            revoked: $row['revokedAt'] instanceof DateTimeImmutable,
            expired: AbstractMcpOAuthGrant::isExpiredAt(
                expiresAt: $row['expiresAt'],
                refreshTokenExpiresAt: $row['refreshTokenExpiresAt'],
                now: $now,
            ),
            redirectUriLoopback: $row['redirectUriLoopback'],
        ));
    }

    public function findOneByIdAndUser(int $id, AnzuUser $user): ?AbstractMcpOAuthGrant
    {
        return $this->findOneBy([
            'id' => $id,
            'user' => $user,
        ]);
    }

    public function findOneByRefreshTokenHash(string $refreshTokenHash): ?AbstractMcpOAuthGrant
    {
        return $this->findOneBy(['refreshTokenHash' => $refreshTokenHash]);
    }

    public function findOneByPreviousRefreshTokenHash(string $refreshTokenHash): ?AbstractMcpOAuthGrant
    {
        return $this->findOneBy(['previousRefreshTokenHash' => $refreshTokenHash]);
    }

    public function findOneBySelector(string $selector): ?AbstractMcpOAuthGrant
    {
        return $this->createQueryBuilder('mcpOAuthGrant')
            ->addSelect('user')
            ->innerJoin('mcpOAuthGrant.user', 'user')
            ->where('mcpOAuthGrant.selector = :selector')
            ->setParameter('selector', $selector)
            ->getQuery()
            ->getOneOrNullResult();
    }

    /**
     * @return Collection<int, AbstractMcpOAuthGrant>
     */
    public function findAllByUser(AnzuUser $user): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('mcpOAuthGrant')
                ->where('mcpOAuthGrant.user = :user')
                ->setParameter('user', $user)
                ->orderBy('mcpOAuthGrant.id', Order::Descending->value)
                ->getQuery()
                ->getResult()
        );
    }

    protected function getEntityClass(): string
    {
        return $this->entityClass;
    }
}
