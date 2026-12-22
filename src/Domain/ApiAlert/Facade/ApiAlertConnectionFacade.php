<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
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
use Closure;
use LogicException;
use Throwable;

final readonly class ApiAlertConnectionFacade
{
    private const string MESSAGE_OAUTH_DISABLED = 'An OAuth connection exists only with the "mcp_oauth" config section enabled.';

    public function __construct(
        private PersonalAccessTokenManager $personalAccessTokenManager,
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private ?McpOAuthGrantManager $grantManager,
        private ?McpOAuthGrantRepository $grantRepository,
        private McpConnectionEventFacade $connectionEventFacade,
        private ApiAlertManager $alertManager,
    ) {
    }

    /**
     * Revokes the connection and resolves its alerts in one transaction, so a change of an alert meanwhile rolls the
     * revocation back. The connection always goes first: with different orders two transactions could wait for each other.
     * The caller passes the returned credential to recordRevocation(), because a sent record or notification cannot be
     * taken back.
     *
     * @param Closure(bool $connection): void $resolveAlerts
     *
     * @return AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null null when the connection was deleted or revoked meanwhile
     *
     * @throws Throwable
     */
    public function storeDisconnect(McpConnection $connection, Closure $resolveAlerts): AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null
    {
        $this->alertManager->beginTransaction();
        try {
            $revokedCredential = $this->storeRevocation($connection);
            $resolveAlerts(null !== $revokedCredential);
        } catch (Throwable $exception) {
            $this->alertManager->rollback();

            throw $exception;
        }
        $this->alertManager->commit();

        return $revokedCredential;
    }

    public function recordRevocation(AbstractPersonalAccessToken|AbstractMcpOAuthGrant $credential, McpConnectionRevocationCause $cause): void
    {
        $this->connectionEventFacade->recordRevoked($credential, $cause);
    }

    private function storeRevocation(McpConnection $connection): AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null
    {
        return match ($connection->authMethod) {
            McpAuthMethod::PersonalAccessToken => $this->storePersonalAccessTokenRevocation($connection),
            McpAuthMethod::OAuth => $this->storeGrantRevocation($connection),
        };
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
