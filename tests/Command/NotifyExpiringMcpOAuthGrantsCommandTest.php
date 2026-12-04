<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Command;

use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingMcpOAuthGrantNotifier;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use DateTimeImmutable;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class NotifyExpiringMcpOAuthGrantsCommandTest extends AbstractControllerTestCase
{
    use McpOAuthTestTrait;

    private const string COMMAND_NAME = 'anzu:mcp-oauth:notify-expiring';

    public function testNotifiesConnectionsEndingInSevenDaysAndInOneDay(): void
    {
        $inSevenDaysId = $this->createGrantEndingAt(new DateTimeImmutable('+7 days')->setTime(12, 0));
        $inOneDayId = $this->createGrantEndingAt(new DateTimeImmutable('+12 hours'));
        $this->createGrantEndingAt(new DateTimeImmutable('+3 days'));
        $this->stampGrant(
            $this->createGrantEndingAt(new DateTimeImmutable('+7 days')->setTime(12, 0)),
            [McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT => new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO)],
        );
        $this->stampGrant(
            $this->createGrantEndingAt(new DateTimeImmutable('+12 hours')),
            [McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => new DateTimeImmutable('+1 hour')],
        );

        $commandTester = new CommandTester(new Application(self::$kernel)->find(self::COMMAND_NAME));
        $commandTester->execute([]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertSame(
            [
                ['grantId' => $inSevenDaysId, 'daysRemaining' => 7],
                ['grantId' => $inOneDayId, 'daysRemaining' => 1],
            ],
            self::getContainer()->get(RecordingMcpOAuthGrantNotifier::class)->expiringNotices,
        );
        self::assertStringContainsString('Dispatched 2 expiry notification(s).', $commandTester->getDisplay());
    }

    private function createGrantEndingAt(DateTimeImmutable $expiresAt): int
    {
        $grantId = (int) $this->findGrantByRefreshToken($this->runAuthorizationFlow(UserFixtures::TOKEN_MANAGER_ID)->refreshToken)->getId();
        $this->stampGrant($grantId, [McpOAuthTestConfiguration::GRANT_COLUMN_EXPIRES_AT => $expiresAt, McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_EXPIRES_AT => $expiresAt]);

        return $grantId;
    }
}
