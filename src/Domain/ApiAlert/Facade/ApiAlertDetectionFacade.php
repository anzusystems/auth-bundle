<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Builder\ApiAlertDetectionContextBuilder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Dispatcher\ApiAlertEventDispatcher;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertClientConnectionCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertDetectedFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertDetectionBatch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleConfigProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Event\ApiAlertAutoDisconnectedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertEscalatedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertOwnerNotifiedEvent;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Facade\ApiUsageProcessFacade;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Event\ApiUsageHoursProcessedEvent;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Generator;
use LogicException;
use Psr\Log\LoggerInterface;
use Throwable;

final readonly class ApiAlertDetectionFacade
{
    public const int BATCH_SIZE = 200;
    private const int SECONDS_PER_HOUR = 3_600;
    public const string LOG_MESSAGE_LOCK_LOST = 'API alert detection stopped: the API usage lock was taken over.';
    public const string LOG_MESSAGE_FINDING_FAILED = 'API alert finding failed.';
    public const string LOG_MESSAGE_FINDING_WITHOUT_CONNECTION = 'API alert rule returned a finding of a connection outside the batch.';
    public const string LOG_MESSAGE_AUTO_DISCONNECT_FAILED = 'API alert automatic disconnect failed.';
    public const string LOG_MESSAGE_ESCALATED = 'API alert escalated.';
    public const string LOG_MESSAGE_AUTO_DISCONNECTED = 'API alert disconnected its connection automatically.';

    public function __construct(
        private ApiAlertRuleProvider $ruleProvider,
        private ApiAlertRuleConfigProvider $ruleConfigProvider,
        private ApiAlertConnectionResolver $connectionResolver,
        private ApiAlertDetectionContextBuilder $contextBuilder,
        private ApiAlertRepository $alertRepository,
        private ApiAlertManager $alertManager,
        private ApiAlertFactory $alertFactory,
        private ApiAlertConnectionFacade $connectionFacade,
        private ApiAlertEventDispatcher $eventDispatcher,
        private ApiUsageProcessFacade $processFacade,
        private CurrentAnzuUserProvider $currentUserProvider,
        private LoggerInterface $logger,
    ) {
    }

    public function detect(ApiUsageHoursProcessedEvent $event): void
    {
        $this->currentUserProvider->setConsoleCurrentUser();
        foreach (ApiLogChannel::cases() as $channel) {
            $rules = $this->ruleProvider->provideWindowRules($channel);
            if (empty($rules)) {
                continue;
            }
            $this->detectChannel(channel: $channel, rules: $rules, event: $event);
        }
    }

    /**
     * @param list<ApiAlertWindowRuleInterface> $rules
     */
    private function detectChannel(ApiLogChannel $channel, array $rules, ApiUsageHoursProcessedEvent $event): void
    {
        $groups = $event->groups->filter(
            static fn (ApiLogHourlyGroup $group): bool => $group->channel->is($channel) && $group->credential instanceof ApiLogCredential,
        );
        $configs = $this->ruleConfigProvider->provideConfigs($channel);
        $clientConnectionCounts = $this->contextBuilder->buildClientConnectionCounts($groups);
        $historyOperations = $this->collectHistoryOperations($rules);
        foreach ($this->splitIntoBatches($groups) as $batchGroups) {
            $isEntityManagerOpen = $this->detectBatch(
                channel: $channel,
                rules: $rules,
                configs: $configs,
                event: $event,
                groups: $batchGroups,
                clientConnectionCounts: $clientConnectionCounts,
                historyOperations: $historyOperations,
            );
            if (false === $isEntityManagerOpen) {
                return;
            }
            $this->alertManager->clear();
            if (false === $this->processFacade->renewLock()) {
                $this->logger->warning(self::LOG_MESSAGE_LOCK_LOST, ['channel' => $channel->value]);

                return;
            }
        }
    }

    /**
     * False when the EntityManager closed.
     *
     * @param list<ApiAlertWindowRuleInterface> $rules
     * @param array<string, ApiAlertRuleConfig> $configs
     * @param Collection<int, ApiLogHourlyGroup> $groups
     * @param list<string> $historyOperations
     */
    private function detectBatch(
        ApiLogChannel $channel,
        array $rules,
        array $configs,
        ApiUsageHoursProcessedEvent $event,
        Collection $groups,
        ApiAlertClientConnectionCounts $clientConnectionCounts,
        array $historyOperations,
    ): bool {
        $connections = $this->connectionResolver->resolveConnections($groups);
        $context = $this->contextBuilder->build(
            channel: $channel,
            windowFrom: $event->from,
            windowUntil: $event->until,
            groups: $groups,
            connections: $connections,
            clientConnectionCounts: $clientConnectionCounts,
            historyOperations: $historyOperations,
        );
        $batch = $this->createBatch($connections);
        foreach ($this->collectFindings(rules: $rules, context: $context, configs: $configs, connections: $connections, batch: $batch) as $detected) {
            try {
                $this->applyFinding(
                    detected: $detected,
                    context: $context,
                    connection: $connections[ApiAlertDetectionContext::createConnectionKey($detected->finding->connection)],
                    batch: $batch,
                );
            } catch (Throwable $exception) {
                $this->logger->error(self::LOG_MESSAGE_FINDING_FAILED, [...$this->createLogContext(code: $detected->rule::getCode(), finding: $detected->finding), 'exception' => $exception]);
                if (false === $this->alertManager->getEntityManager()->isOpen()) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * The groups of one connection always stay in one batch.
     *
     * @param Collection<int, ApiLogHourlyGroup> $groups
     *
     * @return Generator<int, Collection<int, ApiLogHourlyGroup>>
     */
    private function splitIntoBatches(Collection $groups): Generator
    {
        $groupsByConnection = [];
        foreach ($groups as $group) {
            $credential = $group->credential;
            if ($credential instanceof ApiLogCredential) {
                $groupsByConnection[$credential->getKey()][] = $group;
            }
        }
        foreach (array_chunk($groupsByConnection, self::BATCH_SIZE) as $batch) {
            yield new ArrayCollection(array_merge(...$batch));
        }
    }

    /**
     * @param list<ApiAlertWindowRuleInterface> $rules
     *
     * @return list<string>
     */
    private function collectHistoryOperations(array $rules): array
    {
        $operations = array_merge(...array_map(
            static fn (ApiAlertWindowRuleInterface $rule): array => $rule->getDefinition()->historyOperations,
            $rules,
        )) |> array_unique(...);
        sort($operations);

        return $operations;
    }

    /**
     * @param array<string, ApiAlertConnection> $connections
     */
    private function createBatch(array $connections): ApiAlertDetectionBatch
    {
        $mcpConnections = array_values(array_map(
            static fn (ApiAlertConnection $connection): McpConnection => $connection->connection,
            $connections,
        ));
        $muted = [];
        $mutedRows = $this->alertRepository->findMutedRulesByConnections(
            connections: $mcpConnections,
            since: AnzuApp::date()->modify(sprintf('-%d days', AbstractApiAlert::MUTE_DAYS)),
        );
        foreach ($mutedRows as $row) {
            $connectionKey = ApiLogCredential::createKey(type: $row['credentialType'], id: $row['credentialId']);
            $connection = $connections[$connectionKey] ?? null;
            if ($connection instanceof ApiAlertConnection) {
                $muted[ApiAlertDetectionBatch::createRuleKey($row['rule'], $connection->connection)] = true;
            }
        }

        return new ApiAlertDetectionBatch(
            openAlerts: $this->alertRepository->findAllOpenByConnections($mcpConnections),
            muted: $muted,
        );
    }

    /**
     * @param list<ApiAlertWindowRuleInterface> $rules
     * @param array<string, ApiAlertRuleConfig> $configs
     * @param array<string, ApiAlertConnection> $connections
     *
     * @return list<ApiAlertDetectedFinding>
     */
    private function collectFindings(
        array $rules,
        ApiAlertDetectionContext $context,
        array $configs,
        array $connections,
        ApiAlertDetectionBatch $batch,
    ): array {
        $findingsByCode = [];
        $codesByHour = [];
        foreach ($rules as $rule) {
            $code = $rule::getCode();
            $config = $configs[$code] ?? throw new LogicException(sprintf('API alert rule "%s" has no config.', $code));
            foreach ($rule->evaluate($context, $config) as $finding) {
                $connection = $connections[ApiAlertDetectionContext::createConnectionKey($finding->connection)] ?? null;
                if (null === $connection) {
                    $this->logger->error(self::LOG_MESSAGE_FINDING_WITHOUT_CONNECTION, $this->createLogContext(code: $code, finding: $finding));

                    continue;
                }
                if ($connection->revoked || $batch->isMuted($code, $finding->connection)) {
                    continue;
                }
                $findingsByCode[$code][] = $finding;
                $codesByHour[$this->createHourKey($finding)][$code] = $code;
            }
        }
        $detected = [];
        foreach ($rules as $rule) {
            $code = $rule::getCode();
            foreach ($findingsByCode[$code] ?? [] as $finding) {
                $detected[] = new ApiAlertDetectedFinding(
                    rule: $rule,
                    config: $configs[$code],
                    finding: $finding,
                    relatedRules: $this->collectRelatedRules(code: $code, hourCodes: $codesByHour[$this->createHourKey($finding)]),
                );
            }
        }

        return $detected;
    }

    /**
     * @param array<string, string> $hourCodes
     *
     * @return list<string>
     */
    private function collectRelatedRules(string $code, array $hourCodes): array
    {
        $related = array_filter(
            $hourCodes,
            static fn (string $hourCode): bool => StringHelper::isNotSame($hourCode, $code),
        ) |> array_values(...);
        sort($related);

        return $related;
    }

    private function createHourKey(ApiAlertFinding $finding): string
    {
        return ApiAlertDetectionContext::createConnectionKey($finding->connection) . '|' . $finding->hour?->getTimestamp();
    }

    private function applyFinding(
        ApiAlertDetectedFinding $detected,
        ApiAlertDetectionContext $context,
        ApiAlertConnection $connection,
        ApiAlertDetectionBatch $batch,
    ): void {
        $finding = $detected->finding;
        if ($batch->isDisconnected($finding->connection)) {
            return;
        }
        $code = $detected->rule::getCode();
        $hour = $context->findWindowHour($finding)
            ?? throw new LogicException(sprintf('API alert rule "%s" returned a finding outside the window hours.', $code));
        $activity = $context->connections[ApiAlertDetectionContext::createConnectionKey($finding->connection)];
        $found = $this->alertFactory->createFromWindowFinding(
            channel: $context->channel,
            detected: $detected,
            connection: $connection,
            hour: $hour,
            activity: $activity,
        );
        $openAlert = $batch->findOpenAlert($code, $finding->connection);
        $wasHigh = $openAlert?->getSeverity()->is(ApiAlertSeverity::High) ?? false;
        $alert = $openAlert instanceof AbstractApiAlert
            ? $this->updateAlert(alert: $openAlert, found: $found)
            : $this->createAlert(alert: $found, batch: $batch);
        if (null === $alert) {
            return;
        }
        $isEscalated = false === $wasHigh && $alert->getSeverity()->is(ApiAlertSeverity::High);
        $isAutoDisconnectFailed = false;
        if ($detected->config->autoDisconnect && false === $connection->ownerProtected && false === $connection->revoked) {
            if ($this->disconnect(alert: $alert, connection: $connection, batch: $batch, finding: $finding)) {
                return;
            }
            $isAutoDisconnectFailed = true;
        }
        if ($isEscalated || $isAutoDisconnectFailed) {
            $this->logger->warning(self::LOG_MESSAGE_ESCALATED, $this->createAlertLogContext($alert));
            $this->eventDispatcher->dispatch(new ApiAlertEscalatedEvent($alert));
        }
        if ($detected->config->ownerNotify && null === $alert->getOwnerNotifiedAt()) {
            $this->alertManager->markOwnerNotified($alert);
            $this->eventDispatcher->dispatch(new ApiAlertOwnerNotifiedEvent(alert: $alert, connectionRevoked: false));
        }
    }

    private function createAlert(AbstractApiAlert $alert, ApiAlertDetectionBatch $batch): AbstractApiAlert
    {
        $this->alertManager->create($alert);
        $batch->addOpenAlert($alert);

        return $alert;
    }

    /**
     * Null for a finding of an hour older than the alert. The same hour writes only a higher severity.
     */
    private function updateAlert(AbstractApiAlert $alert, AbstractApiAlert $found): ?AbstractApiAlert
    {
        $alertHour = intdiv($alert->getLastSeenAt()->getTimestamp(), self::SECONDS_PER_HOUR);
        $foundHour = intdiv($found->getLastSeenAt()->getTimestamp(), self::SECONDS_PER_HOUR);
        if ($foundHour < $alertHour) {
            return null;
        }
        $isNewerHour = $foundHour > $alertHour;
        if (false === $isNewerHour && $found->getSeverity()->getOrder() <= $alert->getSeverity()->getOrder()) {
            return $alert;
        }

        return $this->alertManager->updateFromFinding(alert: $alert, found: $found, isNewerHour: $isNewerHour);
    }

    /**
     * False when the revocation failed; the alert then stays open.
     */
    private function disconnect(AbstractApiAlert $alert, ApiAlertConnection $connection, ApiAlertDetectionBatch $batch, ApiAlertFinding $finding): bool
    {
        try {
            $this->connectionFacade->revokeAutomatically($connection->connection, $alert);
        } catch (Throwable $exception) {
            $this->logger->warning(self::LOG_MESSAGE_AUTO_DISCONNECT_FAILED, [
                ...$this->createLogContext(code: $alert->getRule(), finding: $finding),
                'alertId' => $alert->getId(),
                'exception' => $exception,
            ]);

            return false;
        }
        $batch->markDisconnected($connection->connection);
        $this->alertManager->markOwnerNotified($alert);
        $this->logger->warning(self::LOG_MESSAGE_AUTO_DISCONNECTED, $this->createAlertLogContext($alert));
        $this->eventDispatcher->dispatch(new ApiAlertAutoDisconnectedEvent($alert));
        $this->eventDispatcher->dispatch(new ApiAlertOwnerNotifiedEvent(alert: $alert, connectionRevoked: true));

        return true;
    }

    /**
     * @return array{rule: string, credentialType: string, credentialId: int}
     */
    private function createLogContext(string $code, ApiAlertFinding $finding): array
    {
        return [
            'rule' => $code,
            'credentialType' => $finding->connection->authMethod->value,
            'credentialId' => $finding->connection->id,
        ];
    }

    /**
     * @return array{alertId: int|null, rule: string, severity: string, credentialType: string, credentialId: int}
     */
    private function createAlertLogContext(AbstractApiAlert $alert): array
    {
        return [
            'alertId' => $alert->getId(),
            'rule' => $alert->getRule(),
            'severity' => $alert->getSeverity()->value,
            'credentialType' => $alert->getCredentialType()->value,
            'credentialId' => $alert->getCredentialId(),
        ];
    }
}
