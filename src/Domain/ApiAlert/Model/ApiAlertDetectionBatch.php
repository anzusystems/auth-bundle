<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;

final class ApiAlertDetectionBatch
{
    /**
     * @var array<string, array<string, AbstractApiAlert>> by rule and connection key
     */
    private array $openAlerts = [];

    /**
     * @var array<string, array<string, true>> by rule and connection key
     */
    private array $muted = [];

    /**
     * @var array<string, true> by connection key
     */
    private array $disconnected = [];

    /**
     * @param iterable<AbstractApiAlert> $openAlerts
     * @param list<array{rule: string, credentialType: McpAuthMethod, credentialId: int}> $mutedRules
     */
    public function __construct(
        iterable $openAlerts,
        array $mutedRules,
    ) {
        foreach ($openAlerts as $alert) {
            $this->addOpenAlert($alert);
        }
        foreach ($mutedRules as $mutedRule) {
            $this->muted[$mutedRule['rule']][ApiLogCredential::createKey(type: $mutedRule['credentialType'], id: $mutedRule['credentialId'])] = true;
        }
    }

    public function findOpenAlert(string $rule, McpConnection $connection): ?AbstractApiAlert
    {
        $alert = $this->openAlerts[$rule][$connection->getKey()] ?? null;
        if (null === $alert || false === $alert->isOpen()) {
            return null;
        }

        return $alert;
    }

    public function addOpenAlert(AbstractApiAlert $alert): void
    {
        $this->openAlerts[$alert->getRule()][$alert->getMcpConnection()->getKey()] = $alert;
    }

    public function isMuted(string $rule, McpConnection $connection): bool
    {
        return isset($this->muted[$rule][$connection->getKey()]);
    }

    public function markDisconnected(McpConnection $connection): void
    {
        $this->disconnected[$connection->getKey()] = true;
    }

    public function isDisconnected(McpConnection $connection): bool
    {
        return isset($this->disconnected[$connection->getKey()]);
    }
}
