<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Store;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Redis;
use RedisException;

final class McpOAuthCodeStore
{
    use SerializerAwareTrait;

    public const int LIFETIME_SECONDS = 60;

    private const string KEY_PREFIX = 'mcp_oauth_code:';

    public function __construct(
        private readonly Redis $redis,
    ) {
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function create(string $codeHash, McpOAuthCodeDto $code): void
    {
        $this->redis->set(
            key: self::KEY_PREFIX . $codeHash,
            value: $this->serializer->serialize($code),
            options: ['nx', 'ex' => self::LIFETIME_SECONDS],
        );
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function consumeOneByCodeHash(string $codeHash): ?McpOAuthCodeDto
    {
        $value = $this->redis->getDel(self::KEY_PREFIX . $codeHash);
        if (false === is_string($value)) {
            return null;
        }

        return $this->serializer->deserialize($value, McpOAuthCodeDto::class);
    }
}
