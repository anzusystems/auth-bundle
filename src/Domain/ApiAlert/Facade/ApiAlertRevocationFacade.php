<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\ApiAlertNotificationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Doctrine\ORM\EntityManagerInterface;
use LogicException;
use Psr\Log\LoggerInterface;
use Throwable;

final readonly class ApiAlertRevocationFacade
{
    public const string LOG_MESSAGE_REVOCATION_RULE_FAILED = 'API alert revocation rule failed.';
    public const string LOG_MESSAGE_CLOSING_FAILED = 'Closing the API alerts of a revoked connection failed.';
    private const ApiLogChannel CHANNEL = ApiLogChannel::Mcp;

    /**
     * @param class-string<AnzuUser> $userEntityClass
     */
    public function __construct(
        private ApiAlertRuleProvider $ruleProvider,
        private ApiAlertRuleConfigFactory $ruleConfigFactory,
        private ApiAlertRuleSettingRepository $settingRepository,
        private ApiAlertConnectionResolver $connectionResolver,
        private ApiAlertRepository $alertRepository,
        private ApiAlertManager $alertManager,
        private ApiAlertFactory $alertFactory,
        private ApiAlertNotificationFacade $notificationFacade,
        private EntityManagerInterface $entityManager,
        private LoggerInterface $logger,
        private string $userEntityClass,
    ) {
    }

    public function process(McpConnectionRevocation $revocation): void
    {
        foreach ($this->ruleProvider->provideRevocationRules(self::CHANNEL) as $rule) {
            try {
                $this->applyRevocationRule(rule: $rule, revocation: $revocation);
            } catch (Throwable $exception) {
                $this->logger->error(self::LOG_MESSAGE_REVOCATION_RULE_FAILED, [
                    ...$this->createLogContext($revocation),
                    'rule' => $rule::getCode(),
                    'exception' => $exception,
                ]);
            }
        }
        try {
            $this->alertManager->resolveAllOpenByConnection(
                connection: $revocation->connection,
                resolution: $revocation->cause->operation->is(ApiLogConnectionOperation::Revoked)
                    ? ApiAlertResolution::Disconnected
                    : ApiAlertResolution::AutoDisconnected,
                by: $this->findUser($revocation->cause->byUserId),
            );
        } catch (Throwable $exception) {
            $this->logger->error(self::LOG_MESSAGE_CLOSING_FAILED, [...$this->createLogContext($revocation), 'exception' => $exception]);
        }
    }

    private function applyRevocationRule(ApiAlertRevocationRuleInterface $rule, McpConnectionRevocation $revocation): void
    {
        if ($rule->getOperation()->isNot($revocation->cause->operation)
            || $this->alertRepository->existsByRuleAndConnection($rule::getCode(), $revocation->connection)
        ) {
            return;
        }
        $config = $this->ruleConfigFactory->createFromSetting(
            rule: $rule,
            setting: $this->settingRepository->findOneByChannelAndRule(self::CHANNEL, $rule::getCode()),
        );
        $connection = $this->connectionResolver->resolveConnection($revocation->connection)
            ?? throw new LogicException(sprintf('The revoked connection "%s" does not exist.', $revocation->connection->getKey()));
        $alert = $this->alertManager->create($this->alertFactory->createFromRevocationFinding(
            channel: self::CHANNEL,
            rule: $rule,
            config: $config,
            finding: ApiAlertFinding::createFromRevocation(revocation: $revocation, metric: $rule::getCode()),
            connection: $connection,
            revocation: $revocation,
        ));
        if ($alert->getSeverity()->is(ApiAlertSeverity::High)) {
            $this->notificationFacade->notifyEscalated(alert: $alert, leak: $revocation->cause->leak);
        }
        if ($config->ownerNotify) {
            $this->notificationFacade->notifyConnectionRevoked($alert);
        }
    }

    private function findUser(?int $userId): ?AnzuUser
    {
        if (null === $userId) {
            return null;
        }

        return $this->entityManager->find($this->userEntityClass, $userId);
    }

    /**
     * @return array{credentialType: string, credentialId: int, operation: string}
     */
    private function createLogContext(McpConnectionRevocation $revocation): array
    {
        return [
            'credentialType' => $revocation->connection->authMethod->value,
            'credentialId' => $revocation->connection->id,
            'operation' => $revocation->cause->operation->value,
        ];
    }
}
