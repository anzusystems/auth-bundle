<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Factory;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertDetectedFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Exception\ORMException;

final class ApiAlertFactory
{
    use SerializerAwareTrait;

    /**
     * @param class-string<AbstractApiAlert> $entityClass
     * @param class-string<AnzuUser> $userEntityClass
     */
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly string $entityClass,
        private readonly string $userEntityClass,
        private readonly int $historyDays,
    ) {
    }

    /**
     * @throws SerializerException
     * @throws ORMException
     */
    public function createFromWindowFinding(
        ApiLogChannel $channel,
        ApiAlertDetectedFinding $detected,
        ApiAlertWindowHour $hour,
    ): AbstractApiAlert {
        $evidence = ApiAlertEvidence::createFromWindowHour(
            hour: $hour,
            connectionType: $detected->connection->connectionType,
            comparisons: $detected->finding->comparisons,
            params: $detected->config->params,
            historyDays: $this->historyDays,
            relatedRules: $detected->relatedRules,
        );

        return $this->createAlert(
            rule: $detected->rule,
            finding: $detected->finding,
            connection: $detected->connection,
            evidence: $evidence,
            credentialName: $hour->credentialName,
            credentialClientId: $hour->credentialClientId,
        )
            ->setStatus(ApiAlertStatus::Open)
            ->setChannel($channel)
            ->setFirstSeenAt($hour->lastAt)
            ->setLastSeenAt($hour->lastAt)
        ;
    }

    /**
     * @throws SerializerException
     * @throws ORMException
     */
    public function createFromRevocationFinding(
        ApiLogChannel $channel,
        ApiAlertRevocationRuleInterface $rule,
        ApiAlertRuleConfig $config,
        ApiAlertFinding $finding,
        ApiAlertConnection $connection,
        McpConnectionRevocation $revocation,
    ): AbstractApiAlert {
        $now = AnzuApp::date();
        $credential = ApiLogCredential::createFromConnection($connection->connection);
        $evidence = new ApiAlertEvidence(
            hour: null,
            connectionType: $connection->connectionType,
            comparisons: $finding->comparisons,
            params: $config->params,
            historyDays: $this->historyDays,
            leak: $revocation->cause->leak,
        );

        return $this->createAlert(
            rule: $rule,
            finding: $finding,
            connection: $connection,
            evidence: $evidence,
            credentialName: $credential->name,
            credentialClientId: $credential->clientId,
        )
            ->setStatus(ApiAlertStatus::Resolved)
            ->setResolution(ApiAlertResolution::AutoDisconnected)
            ->setChannel($channel)
            ->setResolvedAt($now)
            ->setFirstSeenAt($now)
            ->setLastSeenAt($now)
            ->setOwnerNotifiedAt($config->ownerNotify ? $now : null)
        ;
    }

    /**
     * @throws SerializerException
     */
    public function createEvidenceFromAlert(AbstractApiAlert $alert): ApiAlertEvidence
    {
        /** @var ApiAlertEvidence $evidence */
        $evidence = $this->serializer->fromArray($alert->getEvidence(), ApiAlertEvidence::class);

        return $evidence;
    }

    /**
     * @return array<string, mixed>
     *
     * @throws SerializerException
     */
    public function createEvidenceData(ApiAlertEvidence $evidence): array
    {
        /** @var array<string, mixed> $evidenceData */
        $evidenceData = $this->serializer->toArray($evidence);

        return $evidenceData;
    }

    /**
     * @throws SerializerException
     * @throws ORMException
     */
    private function createAlert(
        ApiAlertRuleInterface $rule,
        ApiAlertFinding $finding,
        ApiAlertConnection $connection,
        ApiAlertEvidence $evidence,
        string $credentialName,
        ?string $credentialClientId,
    ): AbstractApiAlert {
        return new $this->entityClass()
            ->setRule($rule::getCode())
            ->setSeverity($finding->severity ?? $rule->getDefinition()->baseSeverity)
            ->setUser($this->entityManager->getReference($this->userEntityClass, $connection->ownerId))
            ->setCredentialType($connection->connection->authMethod)
            ->setCredentialId($connection->connection->id)
            ->setCredentialName(mb_substr(string: $credentialName, start: 0, length: AbstractApiAlert::CREDENTIAL_NAME_MAX_LENGTH))
            ->setCredentialClientId(null === $credentialClientId ? null : mb_substr(string: $credentialClientId, start: 0, length: AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH))
            ->setEvidence($this->createEvidenceData($evidence))
        ;
    }
}
