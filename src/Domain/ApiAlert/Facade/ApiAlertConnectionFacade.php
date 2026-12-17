<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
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
        private PersonalAccessTokenFacade $personalAccessTokenFacade,
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private ?McpOAuthGrantFacade $grantFacade,
        private ?McpOAuthGrantRepository $grantRepository,
    ) {
    }

    /**
     * False when the connection was deleted meanwhile, so nothing is left to revoke.
     */
    public function revoke(McpConnection $connection, McpConnectionRevocationCause $cause): bool
    {
        return match ($connection->authMethod) {
            McpAuthMethod::PersonalAccessToken => $this->revokePersonalAccessToken(connection: $connection, cause: $cause),
            McpAuthMethod::OAuth => $this->revokeGrant(connection: $connection, cause: $cause),
        };
    }

    private function revokePersonalAccessToken(McpConnection $connection, McpConnectionRevocationCause $cause): bool
    {
        $personalAccessToken = $this->personalAccessTokenRepository->find($connection->id);
        if (false === $personalAccessToken instanceof AbstractPersonalAccessToken) {
            return false;
        }
        $this->personalAccessTokenFacade->revoke(personalAccessToken: $personalAccessToken, cause: $cause);

        return true;
    }

    private function revokeGrant(McpConnection $connection, McpConnectionRevocationCause $cause): bool
    {
        if (null === $this->grantRepository || null === $this->grantFacade) {
            throw new LogicException(self::MESSAGE_OAUTH_DISABLED);
        }
        $grant = $this->grantRepository->find($connection->id);
        if (false === $grant instanceof AbstractMcpOAuthGrant) {
            return false;
        }
        $this->grantFacade->revoke(grant: $grant, cause: $cause);

        return true;
    }
}
