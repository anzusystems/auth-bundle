<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleUpdateDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlert;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\SerializerBundle\Handler\HandlerResolver;
use AnzuSystems\SerializerBundle\Metadata\MetadataRegistry;
use AnzuSystems\SerializerBundle\OpenApi\SerializerModelDescriber;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Nelmio\ApiDocBundle\Model\Model;
use OpenApi\Annotations\Items;
use OpenApi\Annotations\Property;
use OpenApi\Annotations\Schema;
use OpenApi\Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\TypeInfo\Type;
use Symfony\Component\TypeInfo\TypeIdentifier;

final class ApiAlertOpenApiDescriptionTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    public function testEvidenceDescribesEveryStoredField(): void
    {
        $data = $this->createEvidenceData();

        $evidence = $this->describeProperty(className: ApiAlert::class, path: ['evidence']);

        self::assertEqualsCanonicalizing(
            array_keys($data),
            array_map(static fn (Property $property): string => $property->property, $evidence->properties),
        );
    }

    public function testStateIsAReadOnlyEnum(): void
    {
        $property = $this->describeProperty(className: ApiAlert::class, path: ['state']);

        self::assertSame(TypeIdentifier::STRING->value, $property->type);
        self::assertSame(ApiAlertState::values(), $property->enum);
        self::assertTrue($property->readOnly);
    }

    public function testEvidenceIsSerializedAsStored(): void
    {
        $data = $this->createEvidenceData();
        $alert = $this->createAlert(connection: new McpConnection(
            authMethod: McpAuthMethod::PersonalAccessToken,
            id: 1,
            clientId: null,
            clientName: 'Test client',
        ))->setEvidence($data);

        $output = $this->getSerializer()->toArray($alert);

        self::assertIsArray($output);
        self::assertSame($data, $output['evidence']);
    }

    /**
     * @param class-string $className
     * @param non-empty-list<string> $path
     */
    #[DataProvider('jsonTypeDataProvider')]
    public function testPropertyIsDescribedByItsJsonType(string $className, array $path, string $expectedType, bool $expectedNullable): void
    {
        $property = $this->describeProperty(className: $className, path: $path);

        self::assertSame($expectedType, $property->type);
        self::assertSame($expectedNullable, true === $property->nullable);
    }

    /**
     * @return iterable<string, array{className: class-string, path: non-empty-list<string>, expectedType: string, expectedNullable: bool}>
     */
    public static function jsonTypeDataProvider(): iterable
    {
        yield 'evidence' => [
            'className' => ApiAlert::class,
            'path' => ['evidence'],
            'expectedType' => TypeIdentifier::OBJECT->value,
            'expectedNullable' => false,
        ];
        yield 'parameters of the evidence' => [
            'className' => ApiAlert::class,
            'path' => ['evidence', 'params'],
            'expectedType' => TypeIdentifier::OBJECT->value,
            'expectedNullable' => false,
        ];
        yield 'threshold of a comparison' => [
            'className' => ApiAlert::class,
            'path' => ['evidence', self::EVIDENCE_COMPARISONS, 'threshold'],
            'expectedType' => 'number',
            'expectedNullable' => true,
        ];
        yield 'leak' => [
            'className' => ApiAlert::class,
            'path' => ['evidence', 'leak'],
            'expectedType' => TypeIdentifier::OBJECT->value,
            'expectedNullable' => true,
        ];
        yield 'pending values' => [
            'className' => ApiAlert::class,
            'path' => ['evidence', self::EVIDENCE_PENDING_VALUES],
            'expectedType' => TypeIdentifier::ARRAY->value,
            'expectedNullable' => false,
        ];
        yield 'values of a metric in the confirmed values' => [
            'className' => ApiAlert::class,
            'path' => ['evidence', self::EVIDENCE_CONFIRMED_VALUES, 'values'],
            'expectedType' => TypeIdentifier::ARRAY->value,
            'expectedNullable' => false,
        ];
        yield 'parameters of a rule update' => [
            'className' => ApiAlertRuleUpdateDto::class,
            'path' => ['params'],
            'expectedType' => TypeIdentifier::OBJECT->value,
            'expectedNullable' => false,
        ];
    }

    /**
     * swagger-php validates a oneOf of arrays only when the whole document is generated, and in debug mode its warning
     * fails the generation, so the test checks the objects.
     *
     * @param non-empty-list<string> $path
     */
    #[DataProvider('comparisonValueDataProvider')]
    public function testComparisonValueIsDescribedAsOneOfSchemas(array $path): void
    {
        $property = $this->describeProperty(className: ApiAlert::class, path: $path);

        self::assertTrue($property->nullable);
        self::assertIsArray($property->oneOf);
        self::assertContainsOnlyInstancesOf(Schema::class, $property->oneOf);
        self::assertSame(
            ['number', TypeIdentifier::STRING->value, TypeIdentifier::ARRAY->value],
            array_map(static fn (Schema $schema): string => (string) $schema->type, $property->oneOf),
        );
        $items = $property->oneOf[2]->items;
        self::assertInstanceOf(Items::class, $items);
        self::assertSame(TypeIdentifier::STRING->value, $items->type);
        self::assertTrue($items->nullable);
    }

    /**
     * @return iterable<string, array{path: non-empty-list<string>}>
     */
    public static function comparisonValueDataProvider(): iterable
    {
        yield 'observed' => ['path' => ['evidence', self::EVIDENCE_COMPARISONS, self::EVIDENCE_OBSERVED]];
        yield 'baseline' => ['path' => ['evidence', self::EVIDENCE_COMPARISONS, 'baseline']];
    }

    /**
     * @return array<string, mixed>
     */
    private function createEvidenceData(): array
    {
        /** @var array<string, mixed> $data */
        $data = $this->getSerializer()->toArray(new ApiAlertEvidence(
            hour: new DateTimeImmutable('2026-12-16 10:00:00'),
            connectionType: ApiAlertConnectionType::Hosted,
            comparisons: [new ApiAlertComparison(metric: 'callsPerHour', observed: 1.5, baseline: null, threshold: 2.5)],
            params: ['minCallsPerHour' => 300],
            historyDays: self::HISTORY_DAYS,
            ips: ['192.0.2.1'],
            countries: ['SK'],
            asns: [13_335],
            userAgentFamilies: ['browser'],
            contextIds: ['context-1'],
            relatedRules: [TestNewCountryRule::CODE],
            leak: new McpTokenLeak(
                origin: McpLeakedTokenOrigin::Public,
                tokenKind: McpTokenKind::PersonalAccessToken,
                source: 'ci',
                url: 'https://example.com/build/1',
            ),
        ));

        return $data;
    }

    private function getSerializer(): Serializer
    {
        return self::getContainer()->get(Serializer::class);
    }

    /**
     * @param class-string $className
     * @param non-empty-list<string> $path
     */
    private function describeProperty(string $className, array $path): Schema
    {
        $schema = new Schema([]);
        new SerializerModelDescriber(
            self::getContainer()->get(MetadataRegistry::class),
            self::getContainer()->get(HandlerResolver::class),
        )->describe(new Model(Type::object($className)), $schema);

        foreach ($path as $name) {
            $schema = $this->findProperty(schema: Generator::isDefault($schema->items) ? $schema : $schema->items, name: $name);
        }

        return $schema;
    }

    private function findProperty(Schema $schema, string $name): Property
    {
        $property = array_find($schema->properties, static fn (Property $property): bool => $name === $property->property);
        self::assertInstanceOf(Property::class, $property, sprintf('Property "%s" is not described.', $name));

        return $property;
    }
}
