<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;

final readonly class ApiAlertEvidence
{
    public const int IPS_LIMIT = 10;
    public const int COUNTRIES_LIMIT = 10;
    public const int ASNS_LIMIT = 10;
    public const int USER_AGENT_FAMILIES_LIMIT = 5;
    public const int CONTEXT_IDS_LIMIT = 5;
    public const int COMPARISON_VALUES_LIMIT = 10;

    /**
     * @param list<ApiAlertComparison> $comparisons
     * @param array<string, int> $params
     * @param list<string> $ips
     * @param list<string|null> $countries
     * @param list<int|null> $asns
     * @param list<string> $userAgentFamilies
     * @param list<string> $contextIds
     * @param list<string> $relatedRules
     */
    public function __construct(
        #[Serialize]
        public ?DateTimeImmutable $hour,
        #[Serialize]
        public ?ApiAlertConnectionType $connectionType,
        #[Serialize(type: ApiAlertComparison::class)]
        public array $comparisons,
        #[Serialize(strategy: Serialize::KEYS_VALUES)]
        public array $params,
        #[Serialize]
        public int $historyDays,
        #[Serialize]
        public array $ips = [],
        #[Serialize]
        public array $countries = [],
        #[Serialize]
        public array $asns = [],
        #[Serialize]
        public array $userAgentFamilies = [],
        #[Serialize]
        public array $contextIds = [],
        #[Serialize]
        public array $relatedRules = [],
        #[Serialize]
        public ?McpTokenLeak $leak = null,
    ) {
    }

    /**
     * @param list<ApiAlertComparison> $comparisons
     * @param array<string, int> $params
     * @param list<string> $relatedRules
     */
    public static function createFromWindowHour(
        ApiAlertWindowHour $hour,
        ?ApiAlertConnectionType $connectionType,
        array $comparisons,
        array $params,
        int $historyDays,
        array $relatedRules,
    ): self {
        return new self(
            hour: $hour->hour,
            connectionType: $connectionType,
            comparisons: $comparisons,
            params: $params,
            historyDays: $historyDays,
            ips: array_slice(array: $hour->ips, offset: 0, length: self::IPS_LIMIT),
            countries: array_slice(array: $hour->countries, offset: 0, length: self::COUNTRIES_LIMIT),
            asns: array_slice(array: $hour->asns, offset: 0, length: self::ASNS_LIMIT),
            userAgentFamilies: array_slice(array: $hour->userAgentFamilies, offset: 0, length: self::USER_AGENT_FAMILIES_LIMIT),
            contextIds: array_slice(array: $hour->contextIds, offset: 0, length: self::CONTEXT_IDS_LIMIT),
            relatedRules: $relatedRules,
        );
    }
}
