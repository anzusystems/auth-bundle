<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Serializer\Handler\Handlers;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\SerializerBundle\Context\SerializationContext;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Handler\Handlers\AbstractHandler;
use AnzuSystems\SerializerBundle\Metadata\Metadata;
use AnzuSystems\SerializerBundle\OpenApi\SerializerModelDescriber;

/**
 * The column holds the serializer output of ApiAlertEvidence, so it goes out as stored and is described as that class.
 */
final class ApiAlertEvidenceHandler extends AbstractHandler
{
    /**
     * @return array<array-key, mixed>
     */
    public function serialize(mixed $value, Metadata $metadata, SerializationContext $context): array
    {
        return $this->assertValue($value);
    }

    /**
     * @return array<array-key, mixed>
     */
    public function deserialize(mixed $value, Metadata $metadata): array
    {
        return $this->assertValue($value);
    }

    public function describe(string $property, Metadata $metadata): array
    {
        return [
            'property' => $property,
            SerializerModelDescriber::NESTED_CLASS => ApiAlertEvidence::class,
        ];
    }

    /**
     * @return array<array-key, mixed>
     *
     * @throws SerializerException
     */
    private function assertValue(mixed $value): array
    {
        if (is_array($value)) {
            return $value;
        }

        throw new SerializerException(sprintf('Unsupported value "%s" of an API alert evidence.', get_debug_type($value)));
    }
}
