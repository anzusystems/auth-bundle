<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertClientConnectionCounts;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;

final readonly class ApiAlertDetectionContext
{
    /**
     * @param array<string, ApiAlertConnectionActivity> $connections the connections of one batch by McpConnection::getKey()
     */
    public function __construct(
        public ApiLogChannel $channel,
        public array $connections,
        private ApiAlertClientConnectionCounts $clientConnectionCounts,
    ) {
    }

    /**
     * Counts the connections of the whole run, not only of this batch, including the given one.
     */
    public function countClientConnectionsByAsn(McpConnection $connection, DateTimeImmutable $hour, ?int $asn): int
    {
        return $this->clientConnectionCounts->countByAsn(connection: $connection, hour: $hour, asn: $asn);
    }
}
