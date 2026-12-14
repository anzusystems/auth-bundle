<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Store;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationRequestDto;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Redis;
use RedisException;

final class McpOAuthAuthorizationRequestStore
{
    use SerializerAwareTrait;

    public const int LIFETIME_SECONDS = 600;
    public const string KEY_PREFIX = 'mcp_oauth_request:';

    private const string DECISION_KEY_PREFIX = 'mcp_oauth_request_decision:';
    private const string DECISION_CLAIMED = '1';

    public function __construct(
        private readonly Redis $redis,
        private readonly McpTokenUtil $tokenUtil,
    ) {
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function create(McpOAuthAuthorizationRequestDto $request): void
    {
        $request->signature = $this->createSignature($request);
        $this->redis->set(
            key: self::KEY_PREFIX . $request->requestId,
            value: $this->serializer->serialize($request),
            options: ['nx', 'ex' => self::LIFETIME_SECONDS],
        );
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function findOneByRequestId(string $requestId): ?McpOAuthAuthorizationRequestDto
    {
        return $this->deserialize(value: $this->redis->get(self::KEY_PREFIX . $requestId), requestId: $requestId);
    }

    /**
     * @return bool false when another approve or deny already claimed the decision
     *
     * @throws RedisException
     */
    public function claimDecision(string $requestId): bool
    {
        return true === $this->redis->set(
            key: self::DECISION_KEY_PREFIX . $requestId,
            value: self::DECISION_CLAIMED,
            options: ['nx', 'ex' => self::LIFETIME_SECONDS],
        );
    }

    /**
     * @return bool false when the request expired meanwhile
     *
     * @throws RedisException
     * @throws SerializerException
     */
    public function updateDecision(McpOAuthAuthorizationRequestDto $request): bool
    {
        $request->signature = $this->createSignature($request);

        return true === $this->redis->set(
            key: self::KEY_PREFIX . $request->requestId,
            value: $this->serializer->serialize($request),
            options: ['xx', 'keepttl'],
        );
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    public function consumeOneByRequestId(string $requestId): ?McpOAuthAuthorizationRequestDto
    {
        return $this->deserialize(value: $this->redis->getDel(self::KEY_PREFIX . $requestId), requestId: $requestId);
    }

    /**
     * @throws RedisException
     */
    public function deleteByRequestId(string $requestId): void
    {
        $this->redis->del(self::KEY_PREFIX . $requestId);
    }

    /**
     * @throws SerializerException
     */
    private function deserialize(mixed $value, string $requestId): ?McpOAuthAuthorizationRequestDto
    {
        if (false === is_string($value)) {
            return null;
        }
        $request = $this->serializer->deserialize($value, McpOAuthAuthorizationRequestDto::class);
        $signature = $request->signature;
        if (StringHelper::isNotSame($request->requestId, $requestId)
            || false === $this->tokenUtil->isRecordSignatureMatching(
                signature: $signature,
                purpose: McpHmacPurpose::AuthorizationRequestRecord,
                secret: $requestId,
                payload: $this->serializePayload($request),
            )
        ) {
            return null;
        }
        $request->signature = $signature;

        return $request;
    }

    /**
     * @throws SerializerException
     */
    private function createSignature(McpOAuthAuthorizationRequestDto $request): string
    {
        return $this->tokenUtil->createRecordSignature(
            purpose: McpHmacPurpose::AuthorizationRequestRecord,
            secret: $request->requestId,
            payload: $this->serializePayload($request),
        );
    }

    /**
     * @throws SerializerException
     */
    private function serializePayload(McpOAuthAuthorizationRequestDto $request): string
    {
        $request->signature = null;

        return $this->serializer->serialize($request);
    }
}
