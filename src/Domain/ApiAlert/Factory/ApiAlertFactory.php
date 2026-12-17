<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Factory;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRevocationRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertConnection;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertDetectedFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertFinding;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertWindowHour;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocation;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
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
    ) {
    }

    /**
     * @throws SerializerException
     * @throws ORMException
     */
    public function createFromWindowFinding(
        ApiLogChannel $channel,
        ApiAlertDetectedFinding $detected,
        ApiAlertConnection $connection,
        ApiAlertWindowHour $hour,
        ApiAlertConnectionActivity $activity,
    ): AbstractApiAlert {
        $evidence = new ApiAlertEvidence(
            hour: $hour->hour,
            connectionType: $activity->connectionType,
            comparisons: $detected->finding->comparisons,
            params: $detected->config->params,
            ips: array_slice($hour->ips, 0, ApiAlertEvidence::IPS_LIMIT),
            countries: array_slice($hour->countries, 0, ApiAlertEvidence::COUNTRIES_LIMIT),
            asns: array_slice($hour->asns, 0, ApiAlertEvidence::ASNS_LIMIT),
            userAgentFamilies: array_slice($hour->userAgentFamilies, 0, ApiAlertEvidence::USER_AGENT_FAMILIES_LIMIT),
            contextIds: array_slice($hour->contextIds, 0, ApiAlertEvidence::CONTEXT_IDS_LIMIT),
            relatedRules: $detected->relatedRules,
        );

        return $this->createAlert(
            code: $detected->rule::getCode(),
            finding: $detected->finding,
            connection: $connection,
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
        $evidence = new ApiAlertEvidence(
            hour: null,
            connectionType: $connection->connectionType,
            comparisons: $finding->comparisons,
            params: $config->params,
            leak: $revocation->leak,
        );

        return $this->createAlert(
            code: $rule::getCode(),
            finding: $finding,
            connection: $connection,
            evidence: $evidence,
            credentialName: $connection->connection->clientName,
            credentialClientId: $connection->connection->clientId,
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
     * @throws ORMException
     */
    private function createAlert(
        string $code,
        ApiAlertFinding $finding,
        ApiAlertConnection $connection,
        ApiAlertEvidence $evidence,
        string $credentialName,
        ?string $credentialClientId,
    ): AbstractApiAlert {
        /** @var array<string, mixed> $evidenceData */
        $evidenceData = $this->serializer->toArray($evidence);

        return new $this->entityClass()
            ->setRule($code)
            ->setSeverity($finding->severity)
            ->setUser($this->entityManager->getReference($this->userEntityClass, $connection->ownerId))
            ->setCredentialType($connection->connection->authMethod)
            ->setCredentialId($connection->connection->id)
            ->setCredentialName(mb_substr($credentialName, 0, AbstractApiAlert::CREDENTIAL_NAME_MAX_LENGTH))
            ->setCredentialClientId(null === $credentialClientId ? null : mb_substr($credentialClientId, 0, AbstractApiAlert::CREDENTIAL_NAME_MAX_LENGTH))
            ->setEvidence($evidenceData)
        ;
    }
}
