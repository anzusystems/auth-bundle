<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Command;

use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingPersonalAccessTokenExpiryNotifier;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class NotifyExpiringPersonalAccessTokensCommandTest extends AbstractKernelTestCase
{
    public function testNoticeDaysDependOnTheChannel(): void
    {
        $inThirtyDays = new DateTimeImmutable('+30 days')->setTime(12, 0);
        $inSevenDays = new DateTimeImmutable('+7 days')->setTime(12, 0);
        $inOneDay = new DateTimeImmutable('+12 hours');
        $extInThirtyDaysId = $this->createTokenEndingAt(ApiLogChannel::Ext, $inThirtyDays);
        $extInSevenDaysId = $this->createTokenEndingAt(ApiLogChannel::Ext, $inSevenDays);
        $extInOneDayId = $this->createTokenEndingAt(ApiLogChannel::Ext, $inOneDay);
        $this->createTokenEndingAt(ApiLogChannel::Mcp, $inThirtyDays);
        $mcpInSevenDaysId = $this->createTokenEndingAt(ApiLogChannel::Mcp, $inSevenDays);
        $mcpInOneDayId = $this->createTokenEndingAt(ApiLogChannel::Mcp, $inOneDay);
        $this->stampToken(
            tokenId: $this->createTokenEndingAt(ApiLogChannel::Ext, $inSevenDays),
            columns: [McpOAuthTestConfiguration::PERSONAL_ACCESS_TOKEN_COLUMN_REPLACED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
        );

        $commandTester = new CommandTester(new Application(self::$kernel)->find('anzu:personal-access-token:notify-expiring'));
        $commandTester->execute([]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertSame(
            [
                ['tokenId' => $extInThirtyDaysId, 'daysRemaining' => 30],
                ['tokenId' => $extInSevenDaysId, 'daysRemaining' => 7],
                ['tokenId' => $mcpInSevenDaysId, 'daysRemaining' => 7],
                ['tokenId' => $extInOneDayId, 'daysRemaining' => 1],
                ['tokenId' => $mcpInOneDayId, 'daysRemaining' => 1],
            ],
            self::getContainer()->get(RecordingPersonalAccessTokenExpiryNotifier::class)->expiringNotices,
        );
        self::assertStringContainsString('Dispatched 5 expiry notification(s).', $commandTester->getDisplay());
    }

    private function createTokenEndingAt(ApiLogChannel $channel, DateTimeImmutable $expiresAt): int
    {
        return (int) $this->createToken(userId: UserFixtures::TOKEN_MANAGER_ID, expiresAt: $expiresAt, channel: $channel)->personalAccessToken->getId();
    }
}
