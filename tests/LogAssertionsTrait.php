<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests;

use AnzuSystems\CommonBundle\Messenger\Message\AuditLogMessage;
use LogicException;
use Monolog\Formatter\NormalizerFormatter;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;

trait LogAssertionsTrait
{
    private const string LOG_HANDLER_ID = 'monolog.handler.main';
    private const string LOG_TRANSPORT_ID = 'messenger.transport.common_bundle_log';

    /**
     * @param array<string, mixed> $expectedContext
     */
    protected function assertInfoLoggedOnce(string $message, array $expectedContext): void
    {
        $contexts = [];
        foreach ($this->getLogHandler()->getRecords() as $record) {
            if (Level::Info === $record->level && $message === $record->message) {
                $contexts[] = $record->context;
            }
        }

        self::assertSame([$expectedContext], $contexts);
    }

    protected function assertNotLogged(string $secret, Level $level = Level::Error): void
    {
        $formatter = new NormalizerFormatter();
        $records = array_filter(
            $this->getLogHandler()->getRecords(),
            static fn (object $record): bool => $level === $record->level,
        );
        self::assertNotEmpty($records, sprintf('Nothing was logged at the level %s.', $level->getName()));
        foreach ($records as $record) {
            self::assertStringNotContainsString($secret, json_encode($formatter->format($record), JSON_THROW_ON_ERROR));
        }
    }

    protected function assertNoAuditLogSent(): void
    {
        self::assertSame(0, $this->countSentAuditLogs());
    }

    protected function assertAuditLogSent(): void
    {
        self::assertGreaterThan(0, $this->countSentAuditLogs());
    }

    private function countSentAuditLogs(): int
    {
        $transport = self::getContainer()->get(self::LOG_TRANSPORT_ID);
        if (false === $transport instanceof InMemoryTransport) {
            throw new LogicException(sprintf('Service "%s" is not an in-memory transport.', self::LOG_TRANSPORT_ID));
        }

        return count(array_filter(
            $transport->getSent(),
            static fn (Envelope $envelope): bool => $envelope->getMessage() instanceof AuditLogMessage,
        ));
    }

    private function getLogHandler(): TestHandler
    {
        $handler = self::getContainer()->get(self::LOG_HANDLER_ID);
        if (false === $handler instanceof TestHandler) {
            throw new LogicException(sprintf('Service "%s" is not a test log handler.', self::LOG_HANDLER_ID));
        }

        return $handler;
    }
}
