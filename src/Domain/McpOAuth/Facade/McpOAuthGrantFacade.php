<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Psr\Log\LoggerInterface;

final readonly class McpOAuthGrantFacade
{
    public const string LOG_MESSAGE_TOOLS_UPDATED = 'MCP OAuth connection tools updated.';

    public function __construct(
        private McpOAuthGrantManager $manager,
        private McpOAuthGrantRepository $repository,
        private PersonalAccessTokenToolResolver $toolResolver,
        private PersonalAccessTokenGrantableToolsValidator $grantableToolsValidator,
        private Validator $validator,
        private LoggerInterface $logger,
        private McpConnectionEventFacade $connectionEventFacade,
    ) {
    }

    /**
     * @throws ValidationException
     */
    public function updateTools(AbstractMcpOAuthGrant $grant, McpOAuthConsentDto $tools): AbstractMcpOAuthGrant
    {
        $this->validator->validate($tools);
        $this->grantableToolsValidator->validate(
            readTools: $tools->readTools,
            explicitReadTools: $tools->explicitReadTools,
            writeTools: $tools->writeTools,
            grantableToolNames: $this->toolResolver->resolveGrantableToolNames(),
        );
        $previousReadTools = $grant->getReadTools();
        $previousExplicitReadTools = $grant->getExplicitReadTools();
        $previousWriteTools = $grant->getWriteTools();

        $this->manager->updateTools(
            grant: $grant,
            readTools: $tools->readTools,
            explicitReadTools: $tools->explicitReadTools,
            writeTools: $tools->writeTools,
        );
        $this->logger->info(self::LOG_MESSAGE_TOOLS_UPDATED, [
            ...$this->createLogContext($grant),
            'previousReadTools' => $previousReadTools,
            'previousExplicitReadTools' => $previousExplicitReadTools,
            'previousWriteTools' => $previousWriteTools,
            'readTools' => $grant->getReadTools(),
            'explicitReadTools' => $grant->getExplicitReadTools(),
            'writeTools' => $grant->getWriteTools(),
        ]);

        return $grant;
    }

    public function revoke(AbstractMcpOAuthGrant $grant, ?AnzuUser $byUser = null): AbstractMcpOAuthGrant
    {
        if ($this->revokeUnlessRevoked($grant)) {
            $this->connectionEventFacade->recordRevoked(
                connection: $grant->getMcpConnection(),
                userId: (int) $grant->getUser()->getId(),
                byUserId: $byUser?->getId(),
            );
        }

        return $grant;
    }

    public function revokeReused(AbstractMcpOAuthGrant $grant): AbstractMcpOAuthGrant
    {
        if ($this->revokeUnlessRevoked($grant)) {
            $this->connectionEventFacade->recordReuseRevoked($grant->getMcpConnection(), (int) $grant->getUser()->getId());
        }

        return $grant;
    }

    public function revokeLeaked(AbstractMcpOAuthGrant $grant, McpTokenLeak $leak): AbstractMcpOAuthGrant
    {
        if ($this->revokeUnlessRevoked($grant)) {
            $this->connectionEventFacade->recordLeakRevoked(
                connection: $grant->getMcpConnection(),
                userId: (int) $grant->getUser()->getId(),
                leak: $leak,
            );
        }

        return $grant;
    }

    public function revokeAutomatically(AbstractMcpOAuthGrant $grant, string $rule, int $alertId): AbstractMcpOAuthGrant
    {
        if ($this->revokeUnlessRevoked($grant)) {
            $this->connectionEventFacade->recordAutoRevoked(
                connection: $grant->getMcpConnection(),
                userId: (int) $grant->getUser()->getId(),
                rule: $rule,
                alertId: $alertId,
            );
        }

        return $grant;
    }

    /**
     * @return array{userId: int|null, clientId: string, grantId: int|null}
     */
    public function createLogContext(AbstractMcpOAuthGrant $grant): array
    {
        return [
            'userId' => $grant->getUser()->getId(),
            'clientId' => $grant->getClientId(),
            'grantId' => $grant->getId(),
        ];
    }

    public function deleteByUser(AnzuUser $user): void
    {
        foreach ($this->repository->findAllByUser($user) as $grant) {
            $this->manager->delete($grant, false);
        }
        $this->manager->flush();
    }

    private function revokeUnlessRevoked(AbstractMcpOAuthGrant $grant): bool
    {
        if ($grant->isRevoked()) {
            return false;
        }
        $this->manager->revoke($grant);

        return true;
    }
}
