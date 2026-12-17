<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonThresholdHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonValueHandler;
use AnzuSystems\SerializerBundle\Attributes\Serialize;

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
}
