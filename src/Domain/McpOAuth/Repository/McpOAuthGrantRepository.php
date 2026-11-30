<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Repository;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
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
    public function findAllActiveByUser(AnzuUser $user, DateTimeImmutable $now): Collection
    {
        return new ArrayCollection(
            $this->createQueryBuilder('mcpOAuthGrant')
                ->where('mcpOAuthGrant.user = :user')
                ->andWhere('mcpOAuthGrant.revokedAt IS NULL')
                ->andWhere('mcpOAuthGrant.expiresAt > :now')
                ->andWhere('mcpOAuthGrant.refreshTokenExpiresAt > :now')
                ->setParameter('user', $user)
                ->setParameter('now', $now)
                ->orderBy('mcpOAuthGrant.lastUsedAt', Order::Descending->value)
                ->addOrderBy('mcpOAuthGrant.id', Order::Descending->value)
                ->getQuery()
                ->getResult()
        );
    }

    public function findOneByIdAndUser(int $id, AnzuUser $user): ?AbstractMcpOAuthGrant
    {
        return $this->createQueryBuilder('mcpOAuthGrant')
            ->where('mcpOAuthGrant.id = :id')
            ->andWhere('mcpOAuthGrant.user = :user')
            ->setParameter('id', $id)
            ->setParameter('user', $user)
            ->getQuery()
            ->getOneOrNullResult();
    }

    public function findOneByRefreshTokenHash(string $refreshTokenHash): ?AbstractMcpOAuthGrant
    {
        return $this->findOneBy(['refreshTokenHash' => $refreshTokenHash]);
    }

    public function findOneByPreviousRefreshTokenHash(string $refreshTokenHash): ?AbstractMcpOAuthGrant
    {
        return $this->findOneBy(['previousRefreshTokenHash' => $refreshTokenHash]);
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
