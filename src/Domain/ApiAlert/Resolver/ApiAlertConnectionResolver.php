<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionDetail;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use Doctrine\Common\Collections\Collection;

final readonly class ApiAlertConnectionResolver
{
    /**
     * @param list<string> $protectedRoles
     */
    public function __construct(
        private PersonalAccessTokenRepository $personalAccessTokenRepository,
        private ?McpOAuthGrantRepository $grantRepository,
        private array $protectedRoles,
    ) {
    }

    /**
     * @param Collection<int, ApiLogHourlyGroup> $groups
     *
     * @return array<string, ApiAlertConnection> the connections that are neither revoked nor expired, by McpConnection::getKey()
     */
    public function resolveActiveConnections(Collection $groups): array
    {
        $idsByType = [];
        foreach ($groups as $group) {
            if ($group->credential instanceof ApiLogCredential) {
                $idsByType[$group->credential->type->value][$group->credential->id] = $group->credential->id;
            }
        }

        return array_filter(
            $this->resolveByIds(
                personalAccessTokenIds: array_values($idsByType[McpAuthMethod::PersonalAccessToken->value] ?? []),
                grantIds: array_values($idsByType[McpAuthMethod::OAuth->value] ?? []),
            ),
            static fn (ApiAlertConnection $connection): bool => false === $connection->revoked && false === $connection->expired,
        );
    }

    public function resolveConnection(McpConnection $connection): ?ApiAlertConnection
    {
        $connections = match ($connection->authMethod) {
            McpAuthMethod::PersonalAccessToken => $this->resolveByIds(personalAccessTokenIds: [$connection->id], grantIds: []),
            McpAuthMethod::OAuth => $this->resolveByIds(personalAccessTokenIds: [], grantIds: [$connection->id]),
        };

        return $connections[$connection->getKey()] ?? null;
    }

    /**
     * @param list<int> $personalAccessTokenIds
     * @param list<int> $grantIds
     *
     * @return array<string, ApiAlertConnection>
     */
    private function resolveByIds(array $personalAccessTokenIds, array $grantIds): array
    {
        $now = AnzuApp::date();
        $details = [
            ...$this->personalAccessTokenRepository->findAllConnectionDetailsByIds($personalAccessTokenIds, $now),
            ...$this->grantRepository?->findAllConnectionDetailsByIds($grantIds, $now) ?? [],
        ];
        $connections = [];
        foreach ($details as $detail) {
            $connections[$detail->connection->getKey()] = new ApiAlertConnection(
                connection: $detail->connection,
                ownerId: $detail->ownerId,
                ownerProtected: false === empty(array_intersect($detail->ownerRoles, $this->protectedRoles)),
                revoked: $detail->revoked,
                expired: $detail->expired,
                connectionType: $this->resolveConnectionType($detail),
            );
        }

        return $connections;
    }

    private function resolveConnectionType(McpConnectionDetail $detail): ?ApiAlertConnectionType
    {
        return match ($detail->connection->authMethod) {
            McpAuthMethod::PersonalAccessToken => ApiAlertConnectionType::Local,
            McpAuthMethod::OAuth => ApiAlertConnectionType::createFromRedirectUriLoopback($detail->redirectUriLoopback),
        };
    }
}
