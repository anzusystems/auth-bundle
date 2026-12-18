<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;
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
    public function resolveConnections(Collection $groups): array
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
        $connections = [];
        foreach ($this->personalAccessTokenRepository->findConnectionRowsByIds($personalAccessTokenIds) as $row) {
            $connections[] = $this->createConnection(
                connection: new McpConnection(
                    authMethod: McpAuthMethod::PersonalAccessToken,
                    id: $row['id'],
                    clientId: null,
                    clientName: $row['name'],
                ),
                row: $row,
                expired: AbstractPersonalAccessToken::isExpiredAt(expiresAt: $row['expiresAt'], now: $now),
                connectionType: ApiAlertConnectionType::Local,
            );
        }
        foreach ($this->grantRepository?->findConnectionRowsByIds($grantIds) ?? [] as $row) {
            $connections[] = $this->createConnection(
                connection: new McpConnection(
                    authMethod: McpAuthMethod::OAuth,
                    id: $row['id'],
                    clientId: $row['clientId'],
                    clientName: $row['clientName'],
                ),
                row: $row,
                expired: AbstractMcpOAuthGrant::isExpiredAt(
                    expiresAt: $row['expiresAt'],
                    refreshTokenExpiresAt: $row['refreshTokenExpiresAt'],
                    now: $now,
                ),
                connectionType: ApiAlertConnectionType::createFromRedirectUriLoopback($row['redirectUriLoopback']),
            );
        }

        $keyed = [];
        foreach ($connections as $connection) {
            $keyed[$connection->connection->getKey()] = $connection;
        }

        return $keyed;
    }

    /**
     * @param array{userId: int, roles: list<string>, revokedAt: DateTimeImmutable|null} $row
     */
    private function createConnection(McpConnection $connection, array $row, bool $expired, ?ApiAlertConnectionType $connectionType): ApiAlertConnection
    {
        return new ApiAlertConnection(
            connection: $connection,
            ownerId: $row['userId'],
            ownerProtected: false === empty(array_intersect($row['roles'], $this->protectedRoles)),
            revoked: $row['revokedAt'] instanceof DateTimeImmutable,
            expired: $expired,
            connectionType: $connectionType,
        );
    }
}
