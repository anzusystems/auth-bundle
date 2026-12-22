<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertListedValues;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ApiAlertListedValuesTest extends TestCase
{
    /**
     * @param list<ApiAlertListedValues> $lists
     * @param list<ApiAlertListedValues> $excluded
     * @param list<ApiAlertListedValues> $expected
     */
    #[DataProvider('mergeDataProvider')]
    public function testMerge(array $lists, array $excluded, array $expected): void
    {
        self::assertEquals($expected, ApiAlertListedValues::merge(lists: $lists, excluded: $excluded));
    }

    /**
     * @return iterable<string, array{lists: list<ApiAlertListedValues>, excluded: list<ApiAlertListedValues>, expected: list<ApiAlertListedValues>}>
     */
    public static function mergeDataProvider(): iterable
    {
        yield 'no lists' => [
            'lists' => [],
            'excluded' => [self::createCountries(['SK'])],
            'expected' => [],
        ];
        yield 'duplicates and null' => [
            'lists' => [self::createCountries(['HU', null]), self::createCountries([null, 'SK', 'HU'])],
            'excluded' => [],
            'expected' => [self::createCountries(['HU', null, 'SK'])],
        ];
        yield 'excluded values' => [
            'lists' => [self::createCountries(['HU', null, 'SK'])],
            'excluded' => [self::createCountries(['SK']), self::createCountries([null])],
            'expected' => [self::createCountries(['HU'])],
        ];
        yield 'metric with every value excluded' => ['lists' => [self::createCountries(['SK'])], 'excluded' => [self::createCountries(['SK'])], 'expected' => []];
        yield 'same value of two metrics' => [
            'lists' => [self::createCountries(['1']), self::createIps(['1'])],
            'excluded' => [self::createIps(['1'])],
            'expected' => [self::createCountries(['1'])],
        ];
        yield 'values over the limit' => [
            'lists' => [
                self::createIps(['new']),
                self::createIps(array_map(strval(...), range(1, ApiAlertEvidence::LISTED_VALUES_LIMIT))),
            ],
            'excluded' => [],
            'expected' => [self::createIps(['new', ...array_map(strval(...), range(1, ApiAlertEvidence::LISTED_VALUES_LIMIT - 1))])],
        ];
    }

    /**
     * @param list<string|null> $values
     */
    private static function createCountries(array $values): ApiAlertListedValues
    {
        return new ApiAlertListedValues(metric: TestApiAlertMetric::NewCountries->value, values: $values);
    }

    /**
     * @param list<string|null> $values
     */
    private static function createIps(array $values): ApiAlertListedValues
    {
        return new ApiAlertListedValues(metric: TestApiAlertMetric::InvalidSecretIps->value, values: $values);
    }
}
