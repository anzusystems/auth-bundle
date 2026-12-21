<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use DateTimeImmutable;

final readonly class ApiAlertWindowHour
{
    /**
     * @param array<string, int> $operationCalls
     * @param array<string, int> $failureReasons
     * @param list<string|null> $countries
     * @param list<int|null> $asns
     * @param list<string> $userAgentFamilies
     * @param list<string> $ips
     * @param list<string> $failureIps the IPs of the rejected authentications
     * @param list<string> $contextIds
     */
    public function __construct(
        public DateTimeImmutable $hour,
        public int $calls,
        public array $operationCalls,
        public int $responseBytes,
        public int $denied,
        public int $limited,
        public array $failureReasons,
        public array $countries,
        public array $asns,
        public array $userAgentFamilies,
        public array $ips,
        public array $failureIps,
        public array $contextIds,
        public string $credentialName,
        public ?string $credentialClientId,
        public DateTimeImmutable $lastAt,
    ) {
    }
}
