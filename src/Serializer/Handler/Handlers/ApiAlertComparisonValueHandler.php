<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Serializer\Handler\Handlers;

use AnzuSystems\SerializerBundle\Context\SerializationContext;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Handler\Handlers\AbstractHandler;
use AnzuSystems\SerializerBundle\Metadata\Metadata;
use OpenApi\Attributes as OA;
use Symfony\Component\TypeInfo\TypeIdentifier;

/**
 * A list holds only texts and null, so the networks of a comparison are written as texts like the keys of a breakdown.
 */
final class ApiAlertComparisonValueHandler extends AbstractHandler
{
    /**
     * @return int|float|string|list<string|null>|null
     */
    public function serialize(mixed $value, Metadata $metadata, SerializationContext $context): int|float|string|array|null
    {
        return $this->assertValue($value);
    }

    /**
     * @return int|float|string|list<string|null>|null
     */
    public function deserialize(mixed $value, Metadata $metadata): int|float|string|array|null
    {
        return $this->assertValue($value);
    }

    public function describe(string $property, Metadata $metadata): array
    {
        return [
            'property' => $property,
            'nullable' => true,
            'oneOf' => [
                new OA\Schema(type: 'number'),
                new OA\Schema(type: TypeIdentifier::STRING->value),
                new OA\Schema(
                    type: TypeIdentifier::ARRAY->value,
                    items: new OA\Items(type: TypeIdentifier::STRING->value, nullable: true),
                ),
            ],
        ];
    }

    /**
     * @return int|float|string|list<string|null>|null
     *
     * @throws SerializerException
     */
    private function assertValue(mixed $value): int|float|string|array|null
    {
        if (null === $value || is_int($value) || is_float($value) || is_string($value)) {
            return $value;
        }
        if (is_array($value)
            && array_is_list($value)
            && array_all($value, static fn (mixed $item): bool => null === $item || is_string($item))
        ) {
            return $value;
        }

        throw new SerializerException(sprintf('Unsupported value "%s" of an API alert comparison.', get_debug_type($value)));
    }
}
