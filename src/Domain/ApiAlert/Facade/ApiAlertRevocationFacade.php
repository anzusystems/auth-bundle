<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Dispatcher\ApiAlertEventDispatcher;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleConfigProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Event\ApiAlertEscalatedEvent;
use AnzuSystems\AuthBundle\Event\ApiAlertOwnerNotifiedEvent;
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
        private ApiAlertRuleConfigProvider $ruleConfigProvider,
        private ApiAlertConnectionResolver $connectionResolver,
        private ApiAlertRepository $alertRepository,
        private ApiAlertManager $alertManager,
        private ApiAlertFactory $alertFactory,
        private ApiAlertEventDispatcher $eventDispatcher,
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
                resolution: $revocation->operation->is(ApiLogConnectionOperation::Revoked)
                    ? ApiAlertResolution::Disconnected
                    : ApiAlertResolution::AutoDisconnected,
                by: $this->findUser($revocation->byUserId),
            );
        } catch (Throwable $exception) {
            $this->logger->error(self::LOG_MESSAGE_CLOSING_FAILED, [...$this->createLogContext($revocation), 'exception' => $exception]);
        }
    }

    private function applyRevocationRule(ApiAlertRevocationRuleInterface $rule, McpConnectionRevocation $revocation): void
    {
        $config = $this->ruleConfigProvider->provideConfig(channel: self::CHANNEL, rule: $rule);
        $finding = $rule->evaluate($revocation, $config);
        if (null === $finding || $this->alertRepository->existsByRuleAndConnection($rule::getCode(), $revocation->connection)) {
            return;
        }
        $connection = $this->connectionResolver->resolveConnection($revocation->connection)
            ?? throw new LogicException(sprintf('The revoked connection "%s:%d" does not exist.', $revocation->connection->authMethod->value, $revocation->connection->id));
        $alert = $this->alertManager->create($this->alertFactory->createFromRevocationFinding(
            channel: self::CHANNEL,
            rule: $rule,
            config: $config,
            finding: $finding,
            connection: $connection,
            revocation: $revocation,
        ));
        if ($alert->getSeverity()->is(ApiAlertSeverity::High)) {
            $this->logger->warning(ApiAlertDetectionFacade::LOG_MESSAGE_ESCALATED, $this->createAlertLogContext(alert: $alert, leak: $revocation->leak));
            $this->eventDispatcher->dispatch(new ApiAlertEscalatedEvent($alert));
        }
        if ($config->ownerNotify) {
            $this->eventDispatcher->dispatch(new ApiAlertOwnerNotifiedEvent(alert: $alert, connectionRevoked: true));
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
            'operation' => $revocation->operation->value,
        ];
    }

    /**
     * @return array{
     *     alertId: int|null,
     *     rule: string,
     *     severity: string,
     *     credentialType: string,
     *     credentialId: int,
     *     origin?: string,
     *     source?: string|null,
     *     tokenKind?: string,
     * }
     */
    private function createAlertLogContext(AbstractApiAlert $alert, ?McpTokenLeak $leak): array
    {
        $context = [
            'alertId' => $alert->getId(),
            'rule' => $alert->getRule(),
            'severity' => $alert->getSeverity()->value,
            'credentialType' => $alert->getCredentialType()->value,
            'credentialId' => $alert->getCredentialId(),
        ];
        if (null === $leak) {
            return $context;
        }

        return [
            ...$context,
            'origin' => $leak->origin->value,
            'source' => $leak->source,
            'tokenKind' => $leak->tokenKind->value,
        ];
    }
}
