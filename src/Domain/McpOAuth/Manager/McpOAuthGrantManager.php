<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Manager;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Domain\AbstractManager;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;

final class McpOAuthGrantManager extends AbstractManager
{
    public function create(AbstractMcpOAuthGrant $grant, bool $flush = true): AbstractMcpOAuthGrant
    {
        $this->trackCreation($grant);
        $this->entityManager->persist($grant);
        $this->flush($flush);

        return $grant;
    }

    public function rotateRefreshToken(
        AbstractMcpOAuthGrant $grant,
        ?string $selector,
        string $refreshTokenHash,
        DateTimeImmutable $refreshTokenExpiresAt,
        ?string $accessTokenHash,
        ?DateTimeImmutable $accessTokenExpiresAt,
        bool $flush = true,
    ): AbstractMcpOAuthGrant {
        $this->trackModification($grant);
        $now = AnzuApp::date();
        $grant
            ->setSelector($selector)
            ->setPreviousRefreshTokenHash($grant->getRefreshTokenHash())
            ->setRefreshTokenHash($refreshTokenHash)
            ->setRefreshTokenRotatedAt($now)
            // The columns hold whole seconds, so a first use in the second of the rotation must count as a use after it.
            ->setLastUsedAt($now->modify('-1 second'))
            ->setRefreshTokenExpiresAt($refreshTokenExpiresAt)
            ->setAccessTokenHash($accessTokenHash)
            ->setAccessTokenExpiresAt($accessTokenExpiresAt)
        ;
        $this->flush($flush);

        return $grant;
    }

    public function extendRefreshToken(
        AbstractMcpOAuthGrant $grant,
        DateTimeImmutable $refreshTokenExpiresAt,
        string $accessTokenHash,
        DateTimeImmutable $accessTokenExpiresAt,
        bool $flush = true,
    ): AbstractMcpOAuthGrant {
        $this->trackModification($grant);
        $grant
            ->setLastUsedAt(AnzuApp::date())
            ->setRefreshTokenExpiresAt($refreshTokenExpiresAt)
            ->setAccessTokenHash($accessTokenHash)
            ->setAccessTokenExpiresAt($accessTokenExpiresAt)
        ;
        $this->flush($flush);

        return $grant;
    }

    /**
     * An update query, not a flush: the flush would raise the locking version and fail a refresh running meanwhile.
     * The loaded entity keeps its value, otherwise any later flush of the request would write the grant after all.
     * Only the loaded version is written: a use verified before a rotation and written after it would count as a use
     * of the new tokens and revoke the grant on a reuse within the grace.
     */
    public function updateLastUsedAt(AbstractMcpOAuthGrant $grant, DateTimeImmutable $lastUsedAt): void
    {
        $this->entityManager->createQueryBuilder()
            ->update($grant::class, 'mcpOAuthGrant')
            ->set('mcpOAuthGrant.lastUsedAt', ':lastUsedAt')
            ->where('mcpOAuthGrant.id = :id')
            ->andWhere('mcpOAuthGrant.lockingVersion = :lockingVersion')
            ->setParameter('lastUsedAt', $lastUsedAt)
            ->setParameter('id', $grant->getId())
            ->setParameter('lockingVersion', $grant->getLockingVersion())
            ->getQuery()
            ->execute()
        ;
    }

    /**
     * An update query for the same reason as updateLastUsedAt(); the grant is reloaded, so no later flush writes it.
     *
     * @param list<string>|null $readTools
     * @param list<string> $explicitReadTools
     * @param list<string> $writeTools
     */
    public function updateTools(
        AbstractMcpOAuthGrant $grant,
        ?array $readTools,
        array $explicitReadTools,
        array $writeTools,
    ): AbstractMcpOAuthGrant {
        $this->trackModification($grant);
        $this->entityManager->createQueryBuilder()
            ->update($grant::class, 'mcpOAuthGrant')
            ->set('mcpOAuthGrant.readTools', ':readTools')
            ->set('mcpOAuthGrant.explicitReadTools', ':explicitReadTools')
            ->set('mcpOAuthGrant.writeTools', ':writeTools')
            ->set('mcpOAuthGrant.modifiedAt', ':modifiedAt')
            ->set('mcpOAuthGrant.modifiedBy', ':modifiedBy')
            ->where('mcpOAuthGrant.id = :id')
            ->setParameter('readTools', $readTools, Types::JSON)
            ->setParameter('explicitReadTools', $explicitReadTools, Types::JSON)
            ->setParameter('writeTools', $writeTools, Types::JSON)
            ->setParameter('modifiedAt', $grant->getModifiedAt())
            ->setParameter('modifiedBy', $grant->getModifiedBy())
            ->setParameter('id', $grant->getId())
            ->getQuery()
            ->execute()
        ;
        $this->entityManager->refresh($grant);

        return $grant;
    }

    /**
     * An update query, so a refresh committed meanwhile cannot fail the revoke. It raises the locking version, so a refresh
     * still running fails its own flush and answers invalid_grant instead.
     *
     * @return bool false when the grant was already revoked, so only one of two concurrent revocations is recorded
     */
    public function revoke(AbstractMcpOAuthGrant $grant): bool
    {
        $this->trackModification($grant);
        $revokedCount = (int) $this->entityManager->createQueryBuilder()
            ->update($grant::class, 'mcpOAuthGrant')
            ->set('mcpOAuthGrant.revokedAt', ':revokedAt')
            ->set('mcpOAuthGrant.modifiedAt', ':modifiedAt')
            ->set('mcpOAuthGrant.modifiedBy', ':modifiedBy')
            ->set('mcpOAuthGrant.lockingVersion', 'mcpOAuthGrant.lockingVersion + 1')
            ->where('mcpOAuthGrant.id = :id')
            ->andWhere('mcpOAuthGrant.revokedAt IS NULL')
            ->setParameter('revokedAt', AnzuApp::date())
            ->setParameter('modifiedAt', $grant->getModifiedAt())
            ->setParameter('modifiedBy', $grant->getModifiedBy())
            ->setParameter('id', $grant->getId())
            ->getQuery()
            ->execute()
        ;
        $this->entityManager->refresh($grant);

        return $revokedCount > 0;
    }

    public function delete(AbstractMcpOAuthGrant $grant, bool $flush = true): void
    {
        $this->entityManager->remove($grant);
        $this->flush($flush);
    }
}
