<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\Entity\AnzuUser;
use LogicException;

final readonly class ApiAlertConnectionFacade
{
    private const string MESSAGE_CONNECTION_NOT_FOUND = 'The connection "%s" of API alert "%d" does not exist.';
    private const string MESSAGE_OAUTH_DISABLED = 'An OAuth connection exists only with the "mcp_oauth" config section enabled.';

    public function __construct(
        private PersonalAccessTokenFacade $personalAccessTokenFacade,
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private ?McpOAuthGrantFacade $grantFacade,
        private ?McpOAuthGrantRepository $grantRepository,
    ) {
    }

    /**
     * @throws LogicException when the connection no longer exists, so the automatic disconnect counts as failed
     */
    public function revokeAutomatically(McpConnection $connection, AbstractApiAlert $alert): void
    {
        $alertId = (int) $alert->getId();
        $notFound = new LogicException(sprintf(self::MESSAGE_CONNECTION_NOT_FOUND, $connection->authMethod->value . ':' . $connection->id, $alertId));
        match ($connection->authMethod) {
            McpAuthMethod::PersonalAccessToken => $this->personalAccessTokenFacade->revokeAutomatically(
                personalAccessToken: $this->findPersonalAccessToken($connection) ?? throw $notFound,
                rule: $alert->getRule(),
                alertId: $alertId,
            ),
            McpAuthMethod::OAuth => $this->getGrantFacade()->revokeAutomatically(
                grant: $this->findGrant($connection) ?? throw $notFound,
                rule: $alert->getRule(),
                alertId: $alertId,
            ),
        };
    }

    /**
     * A connection deleted meanwhile has nothing left to revoke.
     */
    public function revoke(McpConnection $connection, AnzuUser $byUser): void
    {
        if ($connection->authMethod->is(McpAuthMethod::PersonalAccessToken)) {
            $personalAccessToken = $this->findPersonalAccessToken($connection);
            if ($personalAccessToken instanceof AbstractPersonalAccessToken) {
                $this->personalAccessTokenFacade->revoke(personalAccessToken: $personalAccessToken, byUser: $byUser);
            }

            return;
        }
        $grant = $this->findGrant($connection);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            $this->getGrantFacade()->revoke(grant: $grant, byUser: $byUser);
        }
    }

    private function findPersonalAccessToken(McpConnection $connection): ?AbstractPersonalAccessToken
    {
        return $this->personalAccessTokenRepository->find($connection->id);
    }

    private function findGrant(McpConnection $connection): ?AbstractMcpOAuthGrant
    {
        if (null === $this->grantRepository) {
            throw new LogicException(self::MESSAGE_OAUTH_DISABLED);
        }

        return $this->grantRepository->find($connection->id);
    }

    private function getGrantFacade(): McpOAuthGrantFacade
    {
        return $this->grantFacade ?? throw new LogicException(self::MESSAGE_OAUTH_DISABLED);
    }
}
