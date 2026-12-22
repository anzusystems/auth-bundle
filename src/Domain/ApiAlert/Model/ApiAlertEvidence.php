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
    public const int LISTED_VALUES_LIMIT = 50;
    public const string FIELD_PENDING_VALUES = 'pendingValues';
    public const string FIELD_CONFIRMED_VALUES = 'confirmedValues';
    public const string FIELD_PENDING_VALUES_CUT = 'pendingValuesCut';

    /**
     * @param list<ApiAlertComparison> $comparisons
     * @param array<string, int> $params
     * @param list<string> $ips
     * @param list<string|null> $countries
     * @param list<int|null> $asns
     * @param list<string> $userAgentFamilies
     * @param list<string> $contextIds
     * @param list<string> $relatedRules
     * @param list<ApiAlertListedValues> $pendingValues listed values of the findings the owner has not confirmed yet
     * @param list<ApiAlertListedValues> $confirmedValues
     * @param bool $pendingValuesCut the pending values are not complete: a finding had a cut list, or the oldest values did not fit the limit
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
        #[Serialize(type: ApiAlertListedValues::class)]
        public array $pendingValues = [],
        #[Serialize(type: ApiAlertListedValues::class)]
        public array $confirmedValues = [],
        #[Serialize]
        public bool $pendingValuesCut = false,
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
            pendingValues: ApiAlertListedValues::merge(self::collectListedValues($comparisons)),
            pendingValuesCut: self::hasCutComparison($comparisons),
        );
    }

    /**
     * True also for a list that was not cut before: the cut value may be a new one.
     */
    public function hasNewListedValue(self $stored): bool
    {
        if ($this->hasCutList() && false === $stored->hasCutList()) {
            return true;
        }

        return false === empty(ApiAlertListedValues::merge(
            lists: self::collectListedValues($this->comparisons),
            excluded: self::collectListedValues($stored->comparisons),
        ));
    }

    public function hasPendingValue(): bool
    {
        return false === empty($this->pendingValues);
    }

    /**
     * A new value may be among the cut ones.
     */
    public function hasCutList(): bool
    {
        return self::hasCutComparison($this->comparisons);
    }

    /**
     * Takes over the lists of the stored evidence, so a value the owner has not confirmed yet waits for them also when
     * the later findings do not have it.
     */
    public function withStoredValues(self $stored): self
    {
        $pendingValues = ApiAlertListedValues::merge(
            lists: [...$this->pendingValues, ...$stored->pendingValues],
            excluded: $stored->confirmedValues,
        );
        $droppedValues = ApiAlertListedValues::merge(
            lists: $stored->pendingValues,
            excluded: [...$pendingValues, ...$stored->confirmedValues],
        );

        return clone ($this, [
            self::FIELD_PENDING_VALUES => $pendingValues,
            self::FIELD_CONFIRMED_VALUES => $stored->confirmedValues,
            self::FIELD_PENDING_VALUES_CUT => $this->pendingValuesCut || $stored->pendingValuesCut || false === empty($droppedValues),
        ]);
    }

    /**
     * The values of the last finding go first, so the limit does not cut a value that is still used.
     */
    public function withPendingValuesConfirmed(): self
    {
        return clone ($this, [
            self::FIELD_PENDING_VALUES => [],
            self::FIELD_CONFIRMED_VALUES => ApiAlertListedValues::merge([
                ...self::collectListedValues($this->comparisons),
                ...$this->pendingValues,
                ...$this->confirmedValues,
            ]),
            self::FIELD_PENDING_VALUES_CUT => false,
        ]);
    }

    /**
     * @param list<ApiAlertComparison> $comparisons
     */
    private static function hasCutComparison(array $comparisons): bool
    {
        return array_any(
            $comparisons,
            static fn (ApiAlertComparison $comparison): bool => $comparison->observedCut,
        );
    }

    /**
     * @param list<ApiAlertComparison> $comparisons
     *
     * @return list<ApiAlertListedValues> without the comparisons of numbers
     */
    private static function collectListedValues(array $comparisons): array
    {
        $lists = [];
        foreach ($comparisons as $comparison) {
            if (is_array($comparison->observed)) {
                $lists[] = new ApiAlertListedValues(metric: $comparison->metric, values: $comparison->observed);
            }
        }

        return $lists;
    }
}
