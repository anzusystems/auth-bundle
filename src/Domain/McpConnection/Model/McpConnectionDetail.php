<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Model;

use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;

final readonly class McpConnectionDetail
{
    /**
     * @param list<string> $ownerRoles
     * @param bool|null $redirectUriLoopback null for a personal access token and when unknown
     */
    public function __construct(
        public McpConnection $connection,
        public int $ownerId,
        public array $ownerRoles,
        public bool $revoked,
        public bool $expired,
        public ?bool $redirectUriLoopback = null,
    ) {
    }
}
