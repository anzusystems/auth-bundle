<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use LogicException;

final readonly class ApiAlertConnectionFacade
{
    private const string MESSAGE_OAUTH_DISABLED = 'An OAuth connection exists only with the "mcp_oauth" config section enabled.';

    public function __construct(
        private PersonalAccessTokenManager $personalAccessTokenManager,
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private ?McpOAuthGrantManager $grantManager,
        private ?McpOAuthGrantRepository $grantRepository,
        private McpConnectionEventFacade $connectionEventFacade,
    ) {
    }

    /**
     * False when the connection was deleted or revoked meanwhile, so nothing was left to revoke.
     */
    public function revoke(McpConnection $connection, McpConnectionRevocationCause $cause): bool
    {
        $credential = $this->storeRevocation($connection);
        if (null === $credential) {
            return false;
        }
        $this->recordRevocation(credential: $credential, cause: $cause);

        return true;
    }

    /**
     * Only writes the database, so a caller with its own transaction can still roll it back. The caller passes the returned
     * credential to recordRevocation() after the commit, because a sent record or notification cannot be taken back.
     *
     * @return AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null null when the connection was deleted or revoked meanwhile
     */
    public function storeRevocation(McpConnection $connection): AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null
    {
        return match ($connection->authMethod) {
            McpAuthMethod::PersonalAccessToken => $this->storePersonalAccessTokenRevocation($connection),
            McpAuthMethod::OAuth => $this->storeGrantRevocation($connection),
        };
    }

    public function recordRevocation(AbstractPersonalAccessToken|AbstractMcpOAuthGrant $credential, McpConnectionRevocationCause $cause): void
    {
        $this->connectionEventFacade->recordRevoked(
            connection: $credential->getMcpConnection(),
            userId: (int) $credential->getUser()->getId(),
            cause: $cause,
        );
    }

    private function storePersonalAccessTokenRevocation(McpConnection $connection): ?AbstractPersonalAccessToken
    {
        $personalAccessToken = $this->personalAccessTokenRepository->find($connection->id);
        if (false === $personalAccessToken instanceof AbstractPersonalAccessToken
            || false === $this->personalAccessTokenManager->revoke($personalAccessToken)
        ) {
            return null;
        }

        return $personalAccessToken;
    }

    private function storeGrantRevocation(McpConnection $connection): ?AbstractMcpOAuthGrant
    {
        if (null === $this->grantRepository || null === $this->grantManager) {
            throw new LogicException(self::MESSAGE_OAUTH_DISABLED);
        }
        $grant = $this->grantRepository->find($connection->id);
        if (false === $grant instanceof AbstractMcpOAuthGrant || false === $this->grantManager->revoke($grant)) {
            return null;
        }

        return $grant;
    }
}
