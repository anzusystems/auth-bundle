<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;

final readonly class ApiAlertConnection
{
    public function __construct(
        public McpConnection $connection,
        public int $ownerId,
        public bool $ownerProtected,
        public bool $revoked,
        public bool $expired,
        public ?ApiAlertConnectionType $connectionType,
    ) {
    }
}
