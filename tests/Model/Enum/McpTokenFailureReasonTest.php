<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Model\Enum;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Factory\ApiUsageHourlyFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class McpTokenFailureReasonTest extends TestCase
{
    #[DataProvider('usageSummaryReasonDataProvider')]
    public function testReasonMatchesTheUsageSummary(McpTokenFailureReason $reason, string $usageSummaryReason): void
    {
        self::assertSame($reason->value, $usageSummaryReason);
    }

    /**
     * @return iterable<string, array{reason: McpTokenFailureReason, usageSummaryReason: string}>
     */
    public static function usageSummaryReasonDataProvider(): iterable
    {
        yield 'missing token' => [
            'reason' => McpTokenFailureReason::MissingToken,
            'usageSummaryReason' => ApiUsageHourlyFactory::MISSING_TOKEN_FAILURE_REASON,
        ];
        yield 'expired token' => [
            'reason' => McpTokenFailureReason::Expired,
            'usageSummaryReason' => ApiUsageHourlyFactory::EXPIRED_TOKEN_FAILURE_REASON,
        ];
        yield 'invalid secret' => [
            'reason' => McpTokenFailureReason::InvalidSecret,
            'usageSummaryReason' => ApiUsageHourlyFactory::INVALID_SECRET_FAILURE_REASON,
        ];
    }

    public function testUnknownTokenReasonsMatchTheUsageSummary(): void
    {
        $expected = [
            McpTokenFailureReason::MalformedToken->value,
            McpTokenFailureReason::UnknownToken->value,
            McpTokenFailureReason::LegacyTokenRejected->value,
        ];
        $actual = ApiUsageHourlyFactory::UNKNOWN_TOKEN_FAILURE_REASONS;
        sort($expected);
        sort($actual);

        self::assertSame($expected, $actual);
    }
}
