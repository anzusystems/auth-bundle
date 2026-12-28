<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager;

use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Domain\AbstractManager;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;

final class PersonalAccessTokenManager extends AbstractManager
{
    public function create(AbstractPersonalAccessToken $personalAccessToken, bool $flush = true): AbstractPersonalAccessToken
    {
        $this->trackCreation($personalAccessToken);
        $this->entityManager->persist($personalAccessToken);
        $this->flush($flush);

        return $personalAccessToken;
    }

    /**
     * @return bool false when the token was already revoked, so only one of two concurrent revocations is recorded
     */
    public function revoke(AbstractPersonalAccessToken $personalAccessToken): bool
    {
        $this->trackModification($personalAccessToken);
        $revokedCount = (int) $this->entityManager->createQueryBuilder()
            ->update($personalAccessToken::class, 'personalAccessToken')
            ->set('personalAccessToken.revokedAt', ':revokedAt')
            ->set('personalAccessToken.modifiedAt', ':modifiedAt')
            ->set('personalAccessToken.modifiedBy', ':modifiedBy')
            ->where('personalAccessToken.id = :id')
            ->andWhere('personalAccessToken.revokedAt IS NULL')
            ->setParameter('revokedAt', AnzuApp::date())
            ->setParameter('modifiedAt', $personalAccessToken->getModifiedAt())
            ->setParameter('modifiedBy', $personalAccessToken->getModifiedBy())
            ->setParameter('id', $personalAccessToken->getId())
            ->getQuery()
            ->execute()
        ;
        $this->entityManager->refresh($personalAccessToken);

        return $revokedCount > 0;
    }

    /**
     * @return bool false when the token was already replaced or revoked, so only one of two concurrent requests replaces it
     */
    public function replace(AbstractPersonalAccessToken $personalAccessToken, ?DateTimeImmutable $expiresAt, ?DateTimeImmutable $revokedAt): bool
    {
        $this->trackModification($personalAccessToken);
        $replacedCount = (int) $this->entityManager->createQueryBuilder()
            ->update($personalAccessToken::class, 'personalAccessToken')
            ->set('personalAccessToken.replacedAt', ':replacedAt')
            ->set('personalAccessToken.expiresAt', ':expiresAt')
            ->set('personalAccessToken.revokedAt', ':revokedAt')
            ->set('personalAccessToken.modifiedAt', ':modifiedAt')
            ->set('personalAccessToken.modifiedBy', ':modifiedBy')
            ->where('personalAccessToken.id = :id')
            ->andWhere('personalAccessToken.replacedAt IS NULL')
            ->andWhere('personalAccessToken.revokedAt IS NULL')
            ->setParameter('replacedAt', AnzuApp::date())
            ->setParameter('expiresAt', $expiresAt)
            ->setParameter('revokedAt', $revokedAt)
            ->setParameter('modifiedAt', $personalAccessToken->getModifiedAt())
            ->setParameter('modifiedBy', $personalAccessToken->getModifiedBy())
            ->setParameter('id', $personalAccessToken->getId())
            ->getQuery()
            ->execute()
        ;
        $this->entityManager->refresh($personalAccessToken);

        return $replacedCount > 0;
    }

    public function updateTools(
        AbstractPersonalAccessToken $personalAccessToken,
        AbstractPersonalAccessToken $newPersonalAccessToken,
        bool $flush = true,
    ): AbstractPersonalAccessToken {
        $this->trackModification($personalAccessToken);
        $personalAccessToken
            ->setWriteTools($newPersonalAccessToken->getWriteTools())
            ->setReadTools($newPersonalAccessToken->getReadTools())
            ->setExplicitReadTools($newPersonalAccessToken->getExplicitReadTools())
        ;
        $this->flush($flush);

        return $personalAccessToken;
    }

    public function delete(AbstractPersonalAccessToken $personalAccessToken, bool $flush = true): void
    {
        $this->entityManager->remove($personalAccessToken);
        $this->flush($flush);
    }

    public function updateLastUsedAt(AbstractPersonalAccessToken $personalAccessToken, bool $flush = true): AbstractPersonalAccessToken
    {
        $personalAccessToken->setLastUsedAt(AnzuApp::date());
        $this->flush($flush);

        return $personalAccessToken;
    }
}
