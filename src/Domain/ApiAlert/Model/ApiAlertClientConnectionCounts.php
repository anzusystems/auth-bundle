<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use DateTimeImmutable;

final readonly class ApiAlertClientConnectionCounts
{
    /**
     * A network null (a request outside Cloudflare) is a value like any other, under the empty text.
     *
     * @param array<string, string> $clientKeys client key by connection key
     * @param array<string, array<int, array<int|string, array<string, true>>>> $connectionKeys connection keys by client key, hour timestamp and network
     */
    public function __construct(
        private array $clientKeys,
        private array $connectionKeys,
    ) {
    }

    public function countByAsn(McpConnection $connection, DateTimeImmutable $hour, ?int $asn): int
    {
        $clientKey = $this->clientKeys[$connection->getKey()] ?? null;
        if (null === $clientKey) {
            return 0;
        }

        return count($this->connectionKeys[$clientKey][$hour->getTimestamp()][(string) $asn] ?? []);
    }
}
