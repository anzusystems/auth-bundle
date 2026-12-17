<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Model\Enum;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Factory\ApiUsageHourlyFactory;
use PHPUnit\Framework\TestCase;

final class McpTokenFailureReasonTest extends TestCase
{
    public function testMissingTokenMatchesTheUsageSummary(): void
    {
        self::assertSame(McpTokenFailureReason::MissingToken->value, ApiUsageHourlyFactory::MISSING_TOKEN_FAILURE_REASON);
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
