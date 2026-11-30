<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\Contracts\Entity\AnzuUser;

final readonly class McpOAuthGrantFacade
{
    public function __construct(
        private McpOAuthGrantManager $manager,
        private McpOAuthGrantRepository $repository,
    ) {
    }

    public function revoke(AbstractMcpOAuthGrant $grant): AbstractMcpOAuthGrant
    {
        if ($grant->isRevoked()) {
            return $grant;
        }

        return $this->manager->revoke($grant);
    }

    public function deleteByUser(AnzuUser $user): void
    {
        foreach ($this->repository->findAllByUser($user) as $grant) {
            $this->manager->delete($grant, false);
        }
        $this->manager->flush();
    }
}
