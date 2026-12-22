<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonThresholdHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonValueHandler;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use BackedEnum;

final readonly class ApiAlertComparison
{
    /**
     * @param int|float|string|list<string|null>|null $observed
     * @param int|float|string|list<string|null>|null $baseline
     */
    public function __construct(
        #[Serialize]
        public string $metric,
        #[Serialize(handler: ApiAlertComparisonValueHandler::class)]
        public int|float|string|array|null $observed,
        #[Serialize(handler: ApiAlertComparisonValueHandler::class)]
        public int|float|string|array|null $baseline,
        #[Serialize(handler: ApiAlertComparisonThresholdHandler::class)]
        public int|float|null $threshold,
    ) {
    }

    /**
     * @param int|float|list<string|null> $observed
     */
    public static function createThreshold(
        BackedEnum $metric,
        int|float|array $observed,
        int|float $threshold,
        int|float|null $baseline = null,
    ): self {
        return new self(
            metric: (string) $metric->value,
            observed: is_array($observed) ? self::toTexts($observed) : $observed,
            baseline: $baseline,
            threshold: $threshold,
        );
    }

    /**
     * @param list<int|string|null> $new
     * @param list<int|string|null> $known
     */
    public static function createNewValues(BackedEnum $metric, array $new, array $known): self
    {
        return new self(
            metric: (string) $metric->value,
            observed: self::toTexts($new),
            baseline: self::toTexts($known),
            threshold: null,
        );
    }

    /**
     * @param list<int|string|null> $observed
     */
    public static function createObserved(BackedEnum $metric, array $observed): self
    {
        return new self(
            metric: (string) $metric->value,
            observed: self::toTexts($observed),
            baseline: null,
            threshold: null,
        );
    }

    /**
     * The new values come first, so the limit cuts only the confirmed ones and the owner always sees what is new.
     */
    public function mergeConfirmed(self $confirmed): self
    {
        if (false === is_array($this->observed) || false === is_array($confirmed->observed)) {
            return $this;
        }
        $confirmedValues = $confirmed->observed;
        $newValues = array_filter(
            $this->observed,
            static fn (?string $value): bool => false === in_array(needle: $value, haystack: $confirmedValues, strict: true),
        );
        if (empty($newValues)) {
            return $confirmed;
        }

        return new self(
            metric: $this->metric,
            observed: array_slice(array: [...array_values($newValues), ...$confirmedValues], offset: 0, length: ApiAlertEvidence::COMPARISON_VALUES_LIMIT),
            baseline: $this->baseline,
            threshold: $this->threshold,
        );
    }

    /**
     * Numbers such as networks become texts: a list of a comparison holds only texts and null. Each list keeps its first
     * ApiAlertEvidence::COMPARISON_VALUES_LIMIT values, because a client picks its User-Agents itself and could fill the evidence.
     *
     * @param list<int|string|null> $values
     *
     * @return list<string|null>
     */
    private static function toTexts(array $values): array
    {
        return array_map(
            static fn (int|string|null $value): ?string => null === $value ? null : (string) $value,
            array_slice(array: $values, offset: 0, length: ApiAlertEvidence::COMPARISON_VALUES_LIMIT),
        );
    }
}
