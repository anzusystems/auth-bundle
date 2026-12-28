<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Messenger\Message\ApiLogMessage;
use AnzuSystems\CommonBundle\Messenger\Message\AuditLogMessage;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogEvent;
use LogicException;
use Monolog\Formatter\NormalizerFormatter;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\LogRecord;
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
        $this->assertLoggedOnce(level: Level::Info, message: $message, expectedContext: $expectedContext);
    }

    /**
     * @param array<string, mixed> $expectedContext
     */
    protected function assertWarningLoggedOnce(string $message, array $expectedContext): void
    {
        $this->assertLoggedOnce(level: Level::Warning, message: $message, expectedContext: $expectedContext);
    }

    protected function assertLoggedMessageCount(int $expectedCount, Level $level, string $message): void
    {
        $records = array_filter(
            $this->getLogHandler()->getRecords(),
            static fn (LogRecord $record): bool => $level === $record->level && $message === $record->message,
        );

        self::assertCount($expectedCount, $records);
    }

    protected function countRefusalLogs(McpTokenFailureReason $reason): int
    {
        return array_filter(
            $this->getLogHandler()->getRecords(),
            static fn (LogRecord $record): bool => Level::Info === $record->level
                && McpTokenFailure::LOG_MESSAGE === $record->message
                && $reason->value === ($record->context['reason'] ?? null),
        ) |> count(...);
    }

    protected function assertNotLogged(string $secret, Level $expectedLevel = Level::Error): void
    {
        $handler = $this->getLogHandler();
        self::assertTrue($handler->hasRecords($expectedLevel), sprintf('Nothing was logged at the level %s.', $expectedLevel->getName()));
        $formatter = new NormalizerFormatter();
        foreach ($handler->getRecords() as $record) {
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

    /**
     * @param array<string, mixed> $expected fields of the record; the other fields are not compared
     */
    protected function assertApiLogRecordSent(array $expected): void
    {
        $keys = array_keys($expected);
        $records = array_map(
            static fn (array $record): array => array_combine(
                $keys,
                array_map(static fn (string $key): mixed => $record[$key], $keys),
            ),
            $this->getSentApiLogRecords(),
        );

        self::assertContains($expected, $records);
    }

    /**
     * @return array{type: string, id: int, name: string, clientId: string|null}
     */
    protected function createCredentialRecord(McpConnection $connection): array
    {
        return [
            ApiLog::KEY_TYPE => $connection->authMethod->value,
            ApiLog::KEY_ID => $connection->id,
            ApiLog::KEY_NAME => $connection->clientName,
            ApiLog::KEY_CLIENT_ID => $connection->clientId,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function getSentApiLogRecords(?ApiLogEvent $event = null): array
    {
        $records = [];
        foreach ($this->getLogTransport()->getSent() as $envelope) {
            $message = $envelope->getMessage();
            if (false === $message instanceof ApiLogMessage) {
                continue;
            }
            if (null === $event || $event->value === $message->record[ApiLog::FIELD_EVENT]) {
                $records[] = $message->record;
            }
        }

        return $records;
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function getConnectionRecordsByOperation(ApiLogConnectionOperation $operation): array
    {
        return array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => $operation->value === $record[ApiLog::FIELD_OPERATION],
        ) |> array_values(...);
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function getRevocationRecords(): array
    {
        return array_filter(
            $this->getSentApiLogRecords(ApiLogEvent::Connection),
            static fn (array $record): bool => ApiLogConnectionOperation::Created->value !== $record[ApiLog::FIELD_OPERATION],
        ) |> array_values(...);
    }

    /**
     * @param array<string, string>|null $params
     *
     * @return array<string, mixed>
     */
    protected function createAuthFailureRecord(
        McpTokenFailureReason $reason,
        ?McpTokenKind $kind,
        ?McpConnection $connection,
        ?int $userId,
        ApiLogChannel $channel = ApiLogChannel::Mcp,
        ?array $params = null,
    ): array {
        return [
            ApiLog::FIELD_CHANNEL => $channel->value,
            ApiLog::FIELD_PARAMS => $params,
            ApiLog::FIELD_FAILURE_REASON => $reason->value,
            ApiLog::FIELD_TOKEN_KIND => $kind?->value,
            ApiLog::FIELD_CREDENTIAL => null === $connection ? null : $this->createCredentialRecord($connection),
            ApiLog::FIELD_USER_ID => $userId,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function getSentAuthFailureRecords(): array
    {
        return array_map(
            static fn (array $record): array => [
                ApiLog::FIELD_CHANNEL => $record[ApiLog::FIELD_CHANNEL],
                ApiLog::FIELD_PARAMS => $record[ApiLog::FIELD_PARAMS],
                ApiLog::FIELD_FAILURE_REASON => $record[ApiLog::FIELD_FAILURE_REASON],
                ApiLog::FIELD_TOKEN_KIND => $record[ApiLog::FIELD_TOKEN_KIND],
                ApiLog::FIELD_CREDENTIAL => $record[ApiLog::FIELD_CREDENTIAL],
                ApiLog::FIELD_USER_ID => $record[ApiLog::FIELD_USER_ID],
            ],
            $this->getSentApiLogRecords(ApiLogEvent::AuthFailure),
        );
    }

    /**
     * @param array<string, mixed> $expectedContext
     */
    private function assertLoggedOnce(Level $level, string $message, array $expectedContext): void
    {
        $contexts = [];
        foreach ($this->getLogHandler()->getRecords() as $record) {
            if ($level === $record->level && $message === $record->message) {
                $contexts[] = $record->context;
            }
        }

        self::assertSame([$expectedContext], $contexts);
    }

    private function countSentAuditLogs(): int
    {
        return array_filter(
            $this->getLogTransport()->getSent(),
            static fn (Envelope $envelope): bool => $envelope->getMessage() instanceof AuditLogMessage,
        ) |> count(...);
    }

    private function getLogTransport(): InMemoryTransport
    {
        $transport = self::getContainer()->get(self::LOG_TRANSPORT_ID);
        if (false === $transport instanceof InMemoryTransport) {
            throw new LogicException(sprintf('Service "%s" is not an in-memory transport.', self::LOG_TRANSPORT_ID));
        }

        return $transport;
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
