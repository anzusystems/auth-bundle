<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Manager;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Domain\AbstractManager;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;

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
        string $refreshTokenHash,
        DateTimeImmutable $refreshTokenExpiresAt,
        bool $flush = true,
    ): AbstractMcpOAuthGrant {
        $this->trackModification($grant);
        $grant
            ->setPreviousRefreshTokenHash($grant->getRefreshTokenHash())
            ->setRefreshTokenHash($refreshTokenHash)
            ->setRefreshTokenRotatedAt(AnzuApp::date())
            ->setLastUsedAt(AnzuApp::date())
            ->setRefreshTokenExpiresAt($refreshTokenExpiresAt)
        ;
        $this->flush($flush);

        return $grant;
    }

    /**
     * An update query, not a flush: the flush would raise the locking version and fail a refresh running meanwhile.
     * The loaded entity keeps its value, otherwise any later flush of the request would write the grant after all.
     */
    public function updateLastUsedAt(AbstractMcpOAuthGrant $grant, DateTimeImmutable $lastUsedAt): void
    {
        $this->entityManager->createQueryBuilder()
            ->update($grant::class, 'mcpOAuthGrant')
            ->set('mcpOAuthGrant.lastUsedAt', ':lastUsedAt')
            ->where('mcpOAuthGrant.id = :id')
            ->setParameter('lastUsedAt', $lastUsedAt)
            ->setParameter('id', $grant->getId())
            ->getQuery()
            ->execute()
        ;
    }

    /**
     * @param list<string>|null $readTools
     * @param list<string> $explicitReadTools
     * @param list<string> $writeTools
     */
    public function updateTools(
        AbstractMcpOAuthGrant $grant,
        ?array $readTools,
        array $explicitReadTools,
        array $writeTools,
        bool $flush = true,
    ): AbstractMcpOAuthGrant {
        $this->trackModification($grant);
        $grant
            ->setReadTools($readTools)
            ->setExplicitReadTools($explicitReadTools)
            ->setWriteTools($writeTools)
        ;
        $this->flush($flush);

        return $grant;
    }

    public function revoke(AbstractMcpOAuthGrant $grant, bool $flush = true): AbstractMcpOAuthGrant
    {
        $this->trackModification($grant);
        $grant->setRevokedAt(AnzuApp::date());
        $this->flush($flush);

        return $grant;
    }

    public function delete(AbstractMcpOAuthGrant $grant, bool $flush = true): void
    {
        $this->entityManager->remove($grant);
        $this->flush($flush);
    }
}
