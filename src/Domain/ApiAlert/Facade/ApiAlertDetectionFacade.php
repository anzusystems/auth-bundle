<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Contracts\ApiAlertWindowRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Builder\ApiAlertDetectionContextBuilder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertDetectedFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertDetectionBatch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\ApiAlertNotificationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\CommonBundle\Domain\ApiUsage\ApiUsageAnomalyDetectorInterface;
use AnzuSystems\CommonBundle\Domain\ApiUsage\ApiUsageProcessLock;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageProcessedHours;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\ORM\OptimisticLockException;
use Generator;
use LogicException;
use Psr\Log\LoggerInterface;
use Throwable;

final readonly class ApiAlertDetectionFacade implements ApiUsageAnomalyDetectorInterface
{
    public const int BATCH_SIZE = 200;
    private const int SECONDS_PER_HOUR = 3_600;
    public const string LOG_MESSAGE_LOCK_LOST = 'API alert detection stopped: the API usage lock was taken over.';
    public const string LOG_MESSAGE_FINDING_FAILED = 'API alert finding failed.';
    public const string LOG_MESSAGE_AUTO_DISCONNECT_FAILED = 'API alert automatic disconnect failed.';

    public function __construct(
        private ApiAlertRuleProvider $ruleProvider,
        private ApiAlertRuleConfigFactory $ruleConfigFactory,
        private ApiAlertRuleSettingRepository $settingRepository,
        private ApiAlertConnectionResolver $connectionResolver,
        private ApiAlertDetectionContextBuilder $contextBuilder,
        private ApiAlertRepository $alertRepository,
        private ApiAlertManager $alertManager,
        private ApiAlertFactory $alertFactory,
        private ApiAlertConnectionFacade $connectionFacade,
        private ApiAlertNotificationFacade $notificationFacade,
        private ApiUsageProcessLock $processLock,
        private CurrentAnzuUserProvider $currentUserProvider,
        private LoggerInterface $logger,
    ) {
    }

    public function detect(ApiUsageProcessedHours $hours): void
    {
        $this->currentUserProvider->setConsoleCurrentUser();
        foreach (ApiLogChannel::cases() as $channel) {
            $rules = $this->ruleProvider->provideWindowRules($channel);
            if (empty($rules)) {
                continue;
            }
            $this->detectChannel(channel: $channel, rules: $rules, hours: $hours);
        }
    }

    /**
     * @param list<ApiAlertWindowRuleInterface> $rules
     */
    private function detectChannel(ApiLogChannel $channel, array $rules, ApiUsageProcessedHours $hours): void
    {
        $groups = $hours->groups->filter(
            static fn (ApiLogHourlyGroup $group): bool => $group->channel->is($channel) && $group->credential instanceof ApiLogCredential,
        );
        $configs = $this->ruleConfigFactory->createAll(rules: $rules, settings: $this->settingRepository->findAllByChannel($channel));
        $clientConnectionCounts = $this->contextBuilder->buildClientConnectionCounts($groups);
        $historyOperations = $this->collectHistoryOperations($rules);
        foreach ($this->splitIntoBatches($groups) as $batchGroups) {
            $connections = $this->connectionResolver->resolveActiveConnections($batchGroups);
            $context = $this->contextBuilder->build(
                channel: $channel,
                windowFrom: $hours->from,
                groups: $batchGroups,
                connections: $connections,
                clientConnectionCounts: $clientConnectionCounts,
                historyOperations: $historyOperations,
            );
            if (false === $this->detectBatch(context: $context, rules: $rules, configs: $configs, connections: $connections)) {
                return;
            }
            $this->alertManager->clear();
            if (false === $this->processLock->renew()) {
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
     * @param array<string, ApiAlertConnection> $connections
     */
    private function detectBatch(ApiAlertDetectionContext $context, array $rules, array $configs, array $connections): bool
    {
        $batch = $this->createBatch($connections);
        foreach ($this->collectFindings(rules: $rules, context: $context, configs: $configs, connections: $connections, batch: $batch) as $detected) {
            try {
                $this->applyFinding(channel: $context->channel, detected: $detected, batch: $batch);
            } catch (Throwable $exception) {
                $this->logger->error(self::LOG_MESSAGE_FINDING_FAILED, [
                    ...$this->createLogContext(code: $detected->rule::getCode(), connection: $detected->connection->connection),
                    'exception' => $exception,
                ]);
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
        $mcpConnections = array_map(
            static fn (ApiAlertConnection $connection): McpConnection => $connection->connection,
            $connections,
        ) |> array_values(...);

        return new ApiAlertDetectionBatch(
            openAlerts: $this->alertRepository->findAllOpenByConnections($mcpConnections),
            mutedRules: $this->alertRepository->findAllMutedRulesByConnections(
                connections: $mcpConnections,
                since: AnzuApp::date()->modify(sprintf('-%d days', AbstractApiAlert::MUTE_DAYS)),
            ),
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
            foreach ($context->connections as $connectionKey => $activity) {
                if ($batch->isMuted($code, $activity->connection)) {
                    continue;
                }
                foreach ($rule->evaluate(activity: $activity, context: $context, config: $config) as $finding) {
                    $findingsByCode[$code][$connectionKey][] = $finding;
                    $codesByHour[$connectionKey][$this->createHourKey($finding)][$code] = $code;
                }
            }
        }
        $detected = [];
        foreach ($rules as $rule) {
            $code = $rule::getCode();
            foreach ($findingsByCode[$code] ?? [] as $connectionKey => $findings) {
                foreach ($findings as $finding) {
                    $detected[] = new ApiAlertDetectedFinding(
                        rule: $rule,
                        config: $configs[$code],
                        connection: $connections[$connectionKey],
                        finding: $finding,
                        relatedRules: $this->collectRelatedRules(
                            code: $code,
                            hourCodes: $codesByHour[$connectionKey][$this->createHourKey($finding)],
                        ),
                    );
                }
            }
        }

        return $detected;
    }

    /**
     * A finding without a window hour fails in applyFinding(), here it only gets a key of its own.
     */
    private function createHourKey(ApiAlertFinding $finding): int
    {
        return $finding->windowHour?->hour->getTimestamp() ?? 0;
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

    private function applyFinding(ApiLogChannel $channel, ApiAlertDetectedFinding $detected, ApiAlertDetectionBatch $batch): void
    {
        $connection = $detected->connection->connection;
        if ($batch->isDisconnected($connection)) {
            return;
        }
        if ($this->isRevokedMeanwhile($connection)) {
            $batch->markDisconnected($connection);

            return;
        }
        $code = $detected->rule::getCode();
        $hour = $detected->finding->windowHour
            ?? throw new LogicException(sprintf('API alert rule "%s" returned a finding without a window hour.', $code));
        $found = $this->alertFactory->createFromWindowFinding(channel: $channel, detected: $detected, hour: $hour);
        $openAlert = $batch->findOpenAlert($code, $connection);
        if ($openAlert instanceof AbstractApiAlert && $this->isResolvedMeanwhile($openAlert)) {
            return;
        }
        $wasHigh = $openAlert?->getSeverity()->is(ApiAlertSeverity::High) ?? false;
        $alert = $openAlert instanceof AbstractApiAlert
            ? $this->updateAlert(alert: $openAlert, found: $found)
            : $this->createAlert(alert: $found, batch: $batch);
        if (null === $alert) {
            return;
        }
        $isEscalated = false === $wasHigh && $alert->getSeverity()->is(ApiAlertSeverity::High);
        $isAutoDisconnectFailed = false;
        if ($detected->config->autoDisconnect && false === $detected->connection->ownerProtected) {
            if ($this->disconnect(alert: $alert, detected: $detected, batch: $batch)) {
                return;
            }
            $isAutoDisconnectFailed = true;
        }
        if ($isEscalated || $isAutoDisconnectFailed) {
            $this->notificationFacade->notifyEscalated($alert);
        }
        if ($detected->config->ownerNotify) {
            $this->notificationFacade->notifyOwnerWarning($alert);
        }
    }

    /**
     * Null for a connection revoked just before the alert was stored: that revocation may have missed the alert, so it is
     * closed here.
     */
    private function createAlert(AbstractApiAlert $alert, ApiAlertDetectionBatch $batch): ?AbstractApiAlert
    {
        $this->alertManager->create($alert);
        $batch->addOpenAlert($alert);
        $connection = $alert->getMcpConnection();
        if (false === $this->isRevokedMeanwhile($connection)) {
            return $alert;
        }
        $batch->markDisconnected($connection);
        if (false === $this->isResolvedMeanwhile($alert)) {
            $this->alertManager->resolve(alert: $alert, resolution: ApiAlertResolution::Disconnected, by: null);
        }

        return null;
    }

    /**
     * Null for a finding of an hour older than the alert. The same hour writes only a higher severity or a listed value
     * the last stored finding does not have. The confirmation of the owner holds only for the listed values they confirmed.
     */
    private function updateAlert(AbstractApiAlert $alert, AbstractApiAlert $found): ?AbstractApiAlert
    {
        $alertHour = intdiv($alert->getLastSeenAt()->getTimestamp(), self::SECONDS_PER_HOUR);
        $foundHour = intdiv($found->getLastSeenAt()->getTimestamp(), self::SECONDS_PER_HOUR);
        if ($foundHour < $alertHour) {
            return null;
        }
        $isNewerHour = $foundHour > $alertHour;
        $storedEvidence = $this->alertFactory->createEvidenceFromAlert($alert);
        $foundEvidence = $this->alertFactory->createEvidenceFromAlert($found);
        if (false === $isNewerHour
            && false === $foundEvidence->hasNewListedValue($storedEvidence)
            && false === $found->getSeverity()->isHigherThan($alert->getSeverity())
        ) {
            return $alert;
        }
        $evidence = $foundEvidence->withStoredValues($storedEvidence);

        return $this->alertManager->updateFromFinding(
            alert: $alert,
            found: $found,
            evidence: $this->alertFactory->createEvidenceData($evidence),
            isNewerHour: $isNewerHour,
            isConfirmationLost: $alert->getOwnerConfirmedAt() instanceof DateTimeImmutable
                && ($evidence->hasPendingValue() || $evidence->hasFullList()),
        );
    }

    /**
     * False when the revocation failed; the alert then stays open. The alerts of a connection someone else revoked
     * meanwhile are closed by that revocation, which knows its reason and user.
     *
     * @throws OptimisticLockException when the alert changed meanwhile; the connection stays and the next run decides again
     */
    private function disconnect(AbstractApiAlert $alert, ApiAlertDetectedFinding $detected, ApiAlertDetectionBatch $batch): bool
    {
        $connection = $detected->connection->connection;
        try {
            $revokedCredential = $this->storeDisconnect(alert: $alert, connection: $connection);
        } catch (OptimisticLockException $exception) {
            $this->alertManager->revertResolution($alert);

            throw $exception;
        } catch (Throwable $exception) {
            if (false === $alert->isOpen()) {
                $this->alertManager->revertResolution($alert);
            }
            $this->logAutoDisconnectFailed(alert: $alert, exception: $exception);

            return false;
        }
        if (null !== $revokedCredential) {
            $batch->markDisconnected($connection);
            $this->connectionFacade->recordRevocation(
                credential: $revokedCredential,
                cause: McpConnectionRevocationCause::createAuto(rule: $alert->getRule(), alertId: (int) $alert->getId()),
            );
            $this->notificationFacade->notifyAutoDisconnected($alert);

            return true;
        }
        if ($this->isRevokedMeanwhile($connection)) {
            $batch->markDisconnected($connection);

            return true;
        }
        $this->logAutoDisconnectFailed(alert: $alert, exception: null);

        return false;
    }

    /**
     * The version of the alert is checked when it is resolved, so a change of it meanwhile rolls the revocation back.
     *
     * @return AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null the credential revoked by this call
     *
     * @throws Throwable
     */
    private function storeDisconnect(
        AbstractApiAlert $alert,
        McpConnection $connection,
    ): AbstractPersonalAccessToken|AbstractMcpOAuthGrant|null {
        $this->alertManager->beginTransaction();
        try {
            $revokedCredential = $this->connectionFacade->storeRevocation($connection);
            if (null !== $revokedCredential) {
                $this->alertManager->resolve(alert: $alert, resolution: ApiAlertResolution::AutoDisconnected, by: null);
            }
        } catch (Throwable $exception) {
            $this->alertManager->rollback();

            throw $exception;
        }
        $this->alertManager->commit();

        return $revokedCredential;
    }

    /**
     * A deleted connection is not revoked, so its failed automatic disconnect still reaches the admin.
     */
    private function isRevokedMeanwhile(McpConnection $connection): bool
    {
        return $this->connectionResolver->resolveConnection($connection)->revoked ?? false;
    }

    private function isResolvedMeanwhile(AbstractApiAlert $alert): bool
    {
        $this->alertManager->getEntityManager()->refresh($alert);

        return false === $alert->isOpen();
    }

    private function logAutoDisconnectFailed(AbstractApiAlert $alert, ?Throwable $exception): void
    {
        $this->logger->warning(self::LOG_MESSAGE_AUTO_DISCONNECT_FAILED, [
            ...$this->createLogContext(code: $alert->getRule(), connection: $alert->getMcpConnection()),
            'alertId' => $alert->getId(),
            'exception' => $exception,
        ]);
    }

    /**
     * @return array{rule: string, credentialType: string, credentialId: int}
     */
    private function createLogContext(string $code, McpConnection $connection): array
    {
        return ['rule' => $code, ...$connection->toLogContext()];
    }
}
