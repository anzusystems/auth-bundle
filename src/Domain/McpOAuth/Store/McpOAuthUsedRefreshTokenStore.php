<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Store;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthUsedRefreshTokenDto;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use DateTimeImmutable;
use Redis;
use RedisException;

final class McpOAuthUsedRefreshTokenStore
{
    use SerializerAwareTrait;

    public const string KEY_PREFIX = 'mcp_oauth_used_refresh_token:';

    public function __construct(
        private readonly Redis $redis,
        private readonly McpOAuthConfiguration $configuration,
    ) {
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function create(string $tokenHash, AbstractMcpOAuthGrant $grant, DateTimeImmutable $rotatedAt): void
    {
        $this->redis->set(
            key: self::KEY_PREFIX . $tokenHash,
            value: $this->serializer->serialize(new McpOAuthUsedRefreshTokenDto(grantId: (int) $grant->getId(), rotatedAt: $rotatedAt)),
            options: ['ex' => $this->configuration->refreshTokenLifetime],
        );
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function findOneByTokenHash(string $tokenHash): ?McpOAuthUsedRefreshTokenDto
    {
        $value = $this->redis->get(self::KEY_PREFIX . $tokenHash);
        if (false === is_string($value)) {
            return null;
        }

        return $this->serializer->deserialize($value, McpOAuthUsedRefreshTokenDto::class);
    }
}
