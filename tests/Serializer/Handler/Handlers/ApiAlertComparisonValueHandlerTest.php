<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Serializer\Handler\Handlers;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Serializer;
use PHPUnit\Framework\Attributes\DataProvider;

final class ApiAlertComparisonValueHandlerTest extends AbstractKernelTestCase
{
    private const string METRIC = 'asn';

    /**
     * @param int|float|string|list<string|null>|null $observed
     */
    #[DataProvider('valueDataProvider')]
    public function testValueIsSerialized(int|float|string|array|null $observed): void
    {
        $serializer = $this->getSerializer();
        $data = $this->createData($observed);

        self::assertSame($data, $serializer->toArray(new ApiAlertComparison(metric: self::METRIC, observed: $observed, baseline: null, threshold: null)));
        $comparison = $serializer->fromArray($data, ApiAlertComparison::class);
        self::assertInstanceOf(ApiAlertComparison::class, $comparison);
        self::assertSame($observed, $comparison->observed);
    }

    /**
     * @return iterable<string, array{observed: int|float|string|list<string|null>|null}>
     */
    public static function valueDataProvider(): iterable
    {
        yield 'integer' => [
            'observed' => 12,
        ];
        yield 'float' => [
            'observed' => 1.5,
        ];
        yield 'string' => [
            'observed' => 'SK',
        ];
        yield 'null' => [
            'observed' => null,
        ];
        yield 'list of texts and null' => [
            'observed' => ['13335', null],
        ];
    }

    public function testListWithANumberIsRefusedOnSerialization(): void
    {
        $this->expectException(SerializerException::class);

        // @phpstan-ignore argument.type
        $this->getSerializer()->toArray(new ApiAlertComparison(metric: self::METRIC, observed: [13_335], baseline: null, threshold: null));
    }

    public function testListWithANumberIsRefusedOnDeserialization(): void
    {
        $this->expectException(SerializerException::class);

        $this->getSerializer()->fromArray($this->createData([13_335]), ApiAlertComparison::class);
    }

    /**
     * @param int|float|string|array<array-key, mixed>|null $observed
     *
     * @return array<string, mixed>
     */
    private function createData(int|float|string|array|null $observed): array
    {
        return ['metric' => self::METRIC, 'observed' => $observed, 'baseline' => null, 'threshold' => null];
    }

    private function getSerializer(): Serializer
    {
        return self::getContainer()->get(Serializer::class);
    }
}
