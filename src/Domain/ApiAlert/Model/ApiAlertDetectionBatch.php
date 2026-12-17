<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;

final class ApiAlertDetectionBatch
{
    private const string KEY_SEPARATOR = '|';

    /**
     * @var array<string, AbstractApiAlert>
     */
    private array $openAlerts = [];

    /**
     * @var array<string, true>
     */
    private array $disconnected = [];

    /**
     * @param iterable<AbstractApiAlert> $openAlerts
     * @param array<string, true> $muted rule and connection keys
     */
    public function __construct(
        iterable $openAlerts,
        private readonly array $muted,
    ) {
        foreach ($openAlerts as $alert) {
            $this->addOpenAlert($alert);
        }
    }

    public static function createRuleKey(string $rule, McpConnection $connection): string
    {
        return $rule . self::KEY_SEPARATOR . ApiAlertDetectionContext::createConnectionKey($connection);
    }

    public function findOpenAlert(string $rule, McpConnection $connection): ?AbstractApiAlert
    {
        $alert = $this->openAlerts[self::createRuleKey($rule, $connection)] ?? null;
        if (null === $alert || false === $alert->isOpen()) {
            return null;
        }

        return $alert;
    }

    public function addOpenAlert(AbstractApiAlert $alert): void
    {
        $this->openAlerts[self::createRuleKey($alert->getRule(), $alert->getMcpConnection())] = $alert;
    }

    public function isMuted(string $rule, McpConnection $connection): bool
    {
        return isset($this->muted[self::createRuleKey($rule, $connection)]);
    }

    public function markDisconnected(McpConnection $connection): void
    {
        $this->disconnected[ApiAlertDetectionContext::createConnectionKey($connection)] = true;
    }

    public function isDisconnected(McpConnection $connection): bool
    {
        return isset($this->disconnected[ApiAlertDetectionContext::createConnectionKey($connection)]);
    }
}
