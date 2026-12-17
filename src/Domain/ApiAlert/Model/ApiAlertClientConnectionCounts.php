<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use DateTimeImmutable;

final readonly class ApiAlertClientConnectionCounts
{
    private const string KEY_SEPARATOR = '|';

    /**
     * @param array<string, string> $clientKeys client key by connection key
     * @param array<string, int> $counts count of distinct connections by count key
     */
    public function __construct(
        private array $clientKeys,
        private array $counts,
    ) {
    }

    public static function createClientKey(McpAuthMethod $credentialType, string $credentialName): string
    {
        return $credentialType->value . self::KEY_SEPARATOR . $credentialName;
    }

    /**
     * A network null (a request outside Cloudflare) is a value like any other.
     */
    public static function createCountKey(string $clientKey, DateTimeImmutable $hour, ?int $asn): string
    {
        return implode(self::KEY_SEPARATOR, [$clientKey, $hour->getTimestamp(), (string) $asn]);
    }

    public function countByAsn(string $connectionKey, DateTimeImmutable $hour, ?int $asn): int
    {
        $clientKey = $this->clientKeys[$connectionKey] ?? null;
        if (null === $clientKey) {
            return 0;
        }

        return $this->counts[self::createCountKey(clientKey: $clientKey, hour: $hour, asn: $asn)] ?? 0;
    }
}
