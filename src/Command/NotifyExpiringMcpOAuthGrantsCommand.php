<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Command;

use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Exception\AppReadOnlyModeException;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    'anzu:mcp-oauth:notify-expiring',
    'Notify users whose MCP OAuth connections end in 7 days or in 1 day.'
)]
final class NotifyExpiringMcpOAuthGrantsCommand extends Command
{
    private const int EARLY_NOTICE_DAYS = 7;
    private const int FINAL_NOTICE_DAYS = 1;
    private const array NOTIFY_DAYS_REMAINING = [self::EARLY_NOTICE_DAYS, self::FINAL_NOTICE_DAYS];
    private const string WINDOW_LENGTH = '+1 day';

    public function __construct(
        private readonly McpOAuthGrantRepository $grantRepository,
        private readonly McpOAuthGrantNotifierInterface $grantNotifier,
    ) {
        parent::__construct();
    }

    /**
     * @throws AppReadOnlyModeException
     */
    public function __invoke(SymfonyStyle $io): int
    {
        AnzuApp::throwOnReadOnlyMode();

        $notifiedCount = 0;
        foreach (self::NOTIFY_DAYS_REMAINING as $daysRemaining) {
            $notifiedCount += $this->notifyWindow($daysRemaining);
        }

        $io->writeln(sprintf('Dispatched %d expiry notification(s).', $notifiedCount));

        return Command::SUCCESS;
    }

    private function notifyWindow(int $daysRemaining): int
    {
        $dayStart = AnzuApp::date(sprintf('+%d days', $daysRemaining))->setTime(0, 0);
        $from = $dayStart;
        if (self::FINAL_NOTICE_DAYS === $daysRemaining) {
            $from = AnzuApp::date();
        }
        $grants = $this->grantRepository->findAllActiveExpiringBetween(
            from: $from,
            until: $dayStart->modify(self::WINDOW_LENGTH),
        );
        $notifiedCount = 0;
        foreach ($grants as $grant) {
            if ($this->grantNotifier->notifyExpiring($grant, $daysRemaining)) {
                ++$notifiedCount;
            }
        }

        return $notifiedCount;
    }
}
