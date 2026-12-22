<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final readonly class ApiAlertListedValues
{
    /**
     * @param list<string|null> $values
     */
    public function __construct(
        #[Serialize]
        public string $metric,
        #[Serialize]
        public array $values,
    ) {
    }

    /**
     * One list per metric without duplicates and without the excluded values. The limit cuts the last values, so the
     * newest lists go first.
     *
     * @param list<self> $lists
     * @param list<self> $excluded
     *
     * @return list<self>
     */
    public static function merge(array $lists, array $excluded = []): array
    {
        $skippedValues = [];
        foreach ($excluded as $list) {
            $skippedValues[$list->metric] = [...$skippedValues[$list->metric] ?? [], ...$list->values];
        }
        $mergedValues = [];
        foreach ($lists as $list) {
            foreach ($list->values as $value) {
                if (in_array(needle: $value, haystack: $skippedValues[$list->metric] ?? [], strict: true)) {
                    continue;
                }
                $skippedValues[$list->metric][] = $value;
                $mergedValues[$list->metric][] = $value;
            }
        }

        return array_map(
            static fn (int|string $metric, array $values): self => new self(
                metric: (string) $metric,
                values: array_slice(array: $values, offset: 0, length: ApiAlertEvidence::LISTED_VALUES_LIMIT),
            ),
            array_keys($mergedValues),
            $mergedValues,
        );
    }
}
