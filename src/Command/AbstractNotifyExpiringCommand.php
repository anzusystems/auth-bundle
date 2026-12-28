<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Command;

use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Exception\AppReadOnlyModeException;
use DateTimeImmutable;
use Doctrine\Common\Collections\Collection;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * @template T of object
 */
abstract class AbstractNotifyExpiringCommand extends Command
{
    private const int EARLY_NOTICE_DAYS = 7;
    private const int FINAL_NOTICE_DAYS = 1;
    private const string WINDOW_LENGTH = '+1 day';

    /**
     * @throws AppReadOnlyModeException
     */
    public function __invoke(SymfonyStyle $io): int
    {
        AnzuApp::throwOnReadOnlyMode();

        $notifiedCount = 0;
        foreach ($this->getNoticeDays() as $daysRemaining) {
            $notifiedCount += $this->notifyWindow($daysRemaining);
        }

        $io->writeln(sprintf('Dispatched %d expiry notification(s).', $notifiedCount));

        return Command::SUCCESS;
    }

    /**
     * @return Collection<int, T>
     */
    abstract protected function findAllExpiringBetween(DateTimeImmutable $from, DateTimeImmutable $until): Collection;

    /**
     * @param T $expiring
     */
    abstract protected function notifyExpiring(object $expiring, int $daysRemaining): bool;

    /**
     * @return list<int>
     */
    protected function getNoticeDays(): array
    {
        return [self::EARLY_NOTICE_DAYS, self::FINAL_NOTICE_DAYS];
    }

    private function notifyWindow(int $daysRemaining): int
    {
        $dayStart = AnzuApp::date(sprintf('+%d days', $daysRemaining))->setTime(0, 0);
        $from = $dayStart;
        if (self::FINAL_NOTICE_DAYS === $daysRemaining) {
            $from = AnzuApp::date();
        }
        $notifiedCount = 0;
        foreach ($this->findAllExpiringBetween(from: $from, until: $dayStart->modify(self::WINDOW_LENGTH)) as $expiring) {
            if ($this->notifyExpiring($expiring, $daysRemaining)) {
                ++$notifiedCount;
            }
        }

        return $notifiedCount;
    }
}
