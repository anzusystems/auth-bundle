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
 * Two things differ: the empty object of a rule without parameters is an empty array after the read from the database, and
 * an alert stored before the fields of the owner existed does not have them.
 */
final class ApiAlertEvidenceHandler extends AbstractHandler
{
    private const string FIELD_PARAMS = 'params';
    private const array MISSING_FIELDS = [
        'pendingValues' => [],
        'confirmedValues' => [],
        'pendingValuesCut' => false,
    ];

    /**
     * @return array<array-key, mixed>
     */
    public function serialize(mixed $value, Metadata $metadata, SerializationContext $context): array
    {
        $evidence = $this->assertValue($value);
        if (is_array($evidence[self::FIELD_PARAMS] ?? null) && empty($evidence[self::FIELD_PARAMS])) {
            $evidence[self::FIELD_PARAMS] = (object) [];
        }

        return $evidence + self::MISSING_FIELDS;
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
