<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Serializer\Handler\Handlers;

use AnzuSystems\SerializerBundle\Context\SerializationContext;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Handler\Handlers\AbstractHandler;
use AnzuSystems\SerializerBundle\Metadata\Metadata;

/**
 * The serializer describes an int|float union by its first type as an integer, which a fractional threshold fails.
 */
final class ApiAlertComparisonThresholdHandler extends AbstractHandler
{
    public function serialize(mixed $value, Metadata $metadata, SerializationContext $context): int|float|null
    {
        return $this->assertValue($value);
    }

    public function deserialize(mixed $value, Metadata $metadata): int|float|null
    {
        return $this->assertValue($value);
    }

    public function describe(string $property, Metadata $metadata): array
    {
        return [
            'property' => $property,
            'type' => 'number',
            'nullable' => true,
        ];
    }

    /**
     * @throws SerializerException
     */
    private function assertValue(mixed $value): int|float|null
    {
        if (null === $value || is_int($value) || is_float($value)) {
            return $value;
        }

        throw new SerializerException(sprintf('Unsupported threshold "%s" of an API alert comparison.', get_debug_type($value)));
    }
}
