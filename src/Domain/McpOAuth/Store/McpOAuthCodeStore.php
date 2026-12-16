<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Store;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Redis;
use RedisException;

final class McpOAuthCodeStore
{
    use SerializerAwareTrait;

    public const int LIFETIME_SECONDS = 60;
    public const string KEY_PREFIX = 'mcp_oauth_code:';

    public function __construct(
        private readonly Redis $redis,
        private readonly McpTokenUtil $tokenUtil,
    ) {
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function create(string $plainCode, McpOAuthCodeDto $code): void
    {
        $code->signature = $this->createSignature(plainCode: $plainCode, code: $code);
        $this->redis->set(
            key: $this->createKey($plainCode),
            value: $this->serializer->serialize($code),
            options: ['nx', 'ex' => self::LIFETIME_SECONDS],
        );
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function consumeOneByCode(string $plainCode): ?McpOAuthCodeDto
    {
        $value = $this->redis->getDel($this->createKey($plainCode));
        if (false === is_string($value)) {
            return null;
        }
        $code = $this->serializer->deserialize($value, McpOAuthCodeDto::class);
        $signature = $code->signature;

        return $this->tokenUtil->isRecordSignatureMatching(
            signature: $signature,
            purpose: McpHmacPurpose::AuthorizationCodeRecord,
            secret: $plainCode,
            payload: $this->serializePayload($code),
        ) ? $code : null;
    }

    private function createKey(string $plainCode): string
    {
        return self::KEY_PREFIX . $this->tokenUtil->createHmac(McpHmacPurpose::AuthorizationCode, $plainCode);
    }

    /**
     * @throws SerializerException
     */
    private function createSignature(string $plainCode, McpOAuthCodeDto $code): string
    {
        return $this->tokenUtil->createRecordSignature(
            purpose: McpHmacPurpose::AuthorizationCodeRecord,
            secret: $plainCode,
            payload: $this->serializePayload($code),
        );
    }

    /**
     * @throws SerializerException
     */
    private function serializePayload(McpOAuthCodeDto $code): string
    {
        $code->signature = null;

        return $this->serializer->serialize($code);
    }
}
