<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Store;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use Redis;
use RedisException;

final readonly class McpOAuthAccessTokenStore
{
    public const string KEY_PREFIX = 'mcp_oauth_access_token:';

    public function __construct(
        private Redis $redis,
        private McpOAuthConfiguration $configuration,
    ) {
    }

    /**
     * @throws RedisException
     */
    public function create(string $tokenHash, AbstractMcpOAuthGrant $grant): void
    {
        $this->redis->set(
            key: self::KEY_PREFIX . $tokenHash,
            value: (string) $grant->getId(),
            options: ['ex' => $this->configuration->accessTokenLifetime],
        );
    }

    /**
     * @throws RedisException
     */
    public function deleteByTokenHash(string $tokenHash): void
    {
        $this->redis->del(self::KEY_PREFIX . $tokenHash);
    }

    /**
     * @throws RedisException
     */
    public function findGrantIdByTokenHash(string $tokenHash): ?int
    {
        $value = $this->redis->get(self::KEY_PREFIX . $tokenHash);
        if (false === is_string($value)) {
            return null;
        }

        return (int) $value;
    }
}
