<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertBaseline;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHour;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ApiAlertConnectionActivityTest extends TestCase
{
    private const string CLIENT_NAME = 'Example client';
    private const string WINDOW_HOUR = '2026-06-15 12:00:00';
    private const string KNOWN_COUNTRY = 'SK';
    private const string NEW_COUNTRY = 'BR';
    private const int KNOWN_ASN = 6_855;
    private const int NEW_ASN = 13_335;
    private const string KNOWN_FAMILY = 'claude-code';
    private const string NEW_FAMILY = 'curl';
    private const int MIN = 10;
    private const int MULTIPLIER = 3;

    public function testLastDayHoursJoinHistoryAndWindowInOrder(): void
    {
        $windowHour = $this->createWindowHour(hour: self::WINDOW_HOUR, calls: 7, limited: 1);
        $laterWindowHour = $this->createWindowHour(hour: '2026-06-15 13:00:00', calls: 2);
        $activity = $this->createActivity(windowHours: [$windowHour, $laterWindowHour], historyHours: [
            $this->createHistoryHour(hour: '2026-06-15 11:00:00', calls: 5),
            $this->createHistoryHour(hour: '2026-06-14 12:00:00', calls: 4),
            $this->createHistoryHour(hour: '2026-06-14 13:00:00', calls: 3),
        ]);

        $hours = $activity->findLastDayHours(new DateTimeImmutable(self::WINDOW_HOUR));

        self::assertSame(
            [['2026-06-14 13:00:00', 3, 0], ['2026-06-15 11:00:00', 5, 0], [self::WINDOW_HOUR, 7, 1]],
            array_map(
                static fn (ApiUsageConnectionHour $hour): array => [$hour->hour->format('Y-m-d H:i:s'), $hour->calls, $hour->limited],
                $hours,
            ),
        );
    }

    public function testNewValuesAreTheValuesTheHistoryDoesNotKnow(): void
    {
        $hour = $this->createWindowHour(
            hour: self::WINDOW_HOUR,
            countries: [self::KNOWN_COUNTRY, self::NEW_COUNTRY, null],
            asns: [self::KNOWN_ASN, self::NEW_ASN, null],
            userAgentFamilies: [self::KNOWN_FAMILY, self::NEW_FAMILY],
        );
        $activity = $this->createActivity(windowHours: [$hour], historyHours: []);

        self::assertSame([self::NEW_COUNTRY, null], $activity->findNewCountries($hour));
        self::assertSame([self::NEW_ASN, null], $activity->findNewAsns($hour));
        self::assertSame([self::NEW_FAMILY], $activity->findNewUserAgentFamilies($hour));
    }

    /**
     * @param list<int> $historyValues
     */
    #[DataProvider('baselineDataProvider')]
    public function testBaseline(bool $learning, array $historyValues, ApiAlertBaseline $expectedBaseline): void
    {
        $activity = $this->createActivity(windowHours: [], historyHours: [], learning: $learning);

        $baseline = $activity->resolveBaseline(historyValues: $historyValues, min: self::MIN, multiplier: self::MULTIPLIER);

        self::assertSame($expectedBaseline->p95, $baseline->p95);
        self::assertSame($expectedBaseline->threshold, $baseline->threshold);
    }

    /**
     * @return iterable<string, array{learning: bool, historyValues: list<int>, expectedBaseline: ApiAlertBaseline}>
     */
    public static function baselineDataProvider(): iterable
    {
        yield 'learning' => [
            'learning' => true,
            'historyValues' => [100, 200],
            'expectedBaseline' => new ApiAlertBaseline(p95: null, threshold: self::MIN),
        ];
        yield 'no active history hour' => [
            'learning' => false,
            'historyValues' => [0, 0],
            'expectedBaseline' => new ApiAlertBaseline(p95: null, threshold: self::MIN),
        ];
        yield 'multiple of the p95 above the minimum' => [
            'learning' => false,
            'historyValues' => [...array_fill(start_index: 0, count: 100, value: 0), ...range(1, 21)],
            'expectedBaseline' => new ApiAlertBaseline(p95: 20, threshold: 60),
        ];
        yield 'minimum above the multiple of the p95' => [
            'learning' => false,
            'historyValues' => [2, 1, 3],
            'expectedBaseline' => new ApiAlertBaseline(p95: 3, threshold: self::MIN),
        ];
    }

    /**
     * @param list<ApiAlertWindowHour> $windowHours
     * @param list<ApiUsageConnectionHour> $historyHours
     */
    private function createActivity(array $windowHours, array $historyHours, bool $learning = false): ApiAlertConnectionActivity
    {
        return new ApiAlertConnectionActivity(
            connection: new McpConnection(authMethod: McpAuthMethod::OAuth, id: 1, clientId: null, clientName: self::CLIENT_NAME),
            ownerProtected: false,
            connectionType: null,
            learning: $learning,
            windowHours: $windowHours,
            historyHours: $historyHours,
            knownCountries: [self::KNOWN_COUNTRY],
            knownAsns: [self::KNOWN_ASN],
            knownUserAgentFamilies: [self::KNOWN_FAMILY],
        );
    }

    private function createHistoryHour(string $hour, int $calls): ApiUsageConnectionHour
    {
        return new ApiUsageConnectionHour(hour: new DateTimeImmutable($hour), calls: $calls, operationCalls: [], limited: 0);
    }

    /**
     * @param list<string|null> $countries
     * @param list<int|null> $asns
     * @param list<string> $userAgentFamilies
     */
    private function createWindowHour(
        string $hour,
        int $calls = 1,
        int $limited = 0,
        array $countries = [],
        array $asns = [],
        array $userAgentFamilies = [],
    ): ApiAlertWindowHour {
        return new ApiAlertWindowHour(
            hour: new DateTimeImmutable($hour),
            calls: $calls,
            operationCalls: [],
            errors: 0,
            responseBytes: 0,
            denied: 0,
            limited: $limited,
            failureReasons: [],
            countries: $countries,
            asns: $asns,
            userAgentFamilies: $userAgentFamilies,
            ips: [],
            invalidSecretIps: [],
            contextIds: [],
            credentialName: self::CLIENT_NAME,
            credentialClientId: null,
            lastAt: new DateTimeImmutable($hour),
        );
    }
}
