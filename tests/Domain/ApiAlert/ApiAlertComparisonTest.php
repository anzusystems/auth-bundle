<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertComparison;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestApiAlertMetric;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ApiAlertComparisonTest extends TestCase
{
    /**
     * @param array{metric: string, observed: mixed, baseline: mixed, threshold: int|float|null} $expected
     */
    #[DataProvider('namedConstructorDataProvider')]
    public function testNamedConstructor(ApiAlertComparison $comparison, array $expected): void
    {
        self::assertSame($expected, get_object_vars($comparison));
    }

    /**
     * @return iterable<string, array{comparison: ApiAlertComparison, expected: array{metric: string, observed: mixed, baseline: mixed, threshold: int|float|null}}>
     */
    public static function namedConstructorDataProvider(): iterable
    {
        yield 'threshold without a baseline' => [
            'comparison' => ApiAlertComparison::createThreshold(metric: TestApiAlertMetric::CallsPerHour, observed: 12, threshold: 10),
            'expected' => [
                'metric' => 'callsPerHour',
                'observed' => 12,
                'baseline' => null,
                'threshold' => 10,
            ],
        ];
        yield 'threshold with a baseline' => [
            'comparison' => ApiAlertComparison::createThreshold(metric: TestApiAlertMetric::CallsPerHour, observed: 1.5, threshold: 2, baseline: 0.5),
            'expected' => [
                'metric' => 'callsPerHour',
                'observed' => 1.5,
                'baseline' => 0.5,
                'threshold' => 2,
            ],
        ];
        yield 'threshold of a list' => [
            'comparison' => ApiAlertComparison::createThreshold(metric: TestApiAlertMetric::NewCountries, observed: ['SK', null], threshold: 2),
            'expected' => ['metric' => 'newCountries', 'observed' => ['SK', null], 'baseline' => null, 'threshold' => 2],
        ];
        yield 'threshold of a list over the limit' => [
            'comparison' => ApiAlertComparison::createThreshold(
                metric: TestApiAlertMetric::NewCountries,
                observed: array_map(strval(...), range(1, ApiAlertEvidence::COMPARISON_VALUES_LIMIT + 1)),
                threshold: 2,
            ),
            'expected' => [
                'metric' => 'newCountries',
                'observed' => ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10'],
                'baseline' => null,
                'threshold' => 2,
            ],
        ];
        yield 'new texts' => [
            'comparison' => ApiAlertComparison::createNewValues(metric: TestApiAlertMetric::NewCountries, new: ['SK', null], known: ['CZ']),
            'expected' => ['metric' => 'newCountries', 'observed' => ['SK', null], 'baseline' => ['CZ'], 'threshold' => null],
        ];
        yield 'new numbers become texts' => [
            'comparison' => ApiAlertComparison::createNewValues(metric: TestApiAlertMetric::NewCountries, new: [13_335, null], known: [15_169]),
            'expected' => ['metric' => 'newCountries', 'observed' => ['13335', null], 'baseline' => ['15169'], 'threshold' => null],
        ];
        yield 'new values over the limit' => [
            'comparison' => ApiAlertComparison::createNewValues(
                metric: TestApiAlertMetric::NewCountries,
                new: range(1, ApiAlertEvidence::COMPARISON_VALUES_LIMIT + 1),
                known: range(101, 101 + ApiAlertEvidence::COMPARISON_VALUES_LIMIT),
            ),
            'expected' => [
                'metric' => 'newCountries',
                'observed' => ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10'],
                'baseline' => ['101', '102', '103', '104', '105', '106', '107', '108', '109', '110'],
                'threshold' => null,
            ],
        ];
    }
}
