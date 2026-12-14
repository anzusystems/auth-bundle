<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Lock\Exception\LockAcquiringException;
use Symfony\Component\Lock\Exception\LockReleasingException;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class McpOAuthRateLimiter
{
    public const string LOG_MESSAGE_LIMITER_UNAVAILABLE = 'MCP OAuth rate limit skipped: the lock of the rate limiter is unavailable.';
    public const string TOKEN_FAILURE_LOG_KEY_PREFIX = 'tokenFailureLog:';

    // A client with IPv6 owns a whole /64 network and could take a new address for every request.
    private const int IPV4_ANONYMIZED_BYTES = 0;
    private const int IPV6_ANONYMIZED_BYTES = 8;

    public function __construct(
        private RateLimiterFactoryInterface $rateLimiterFactory,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * @throws McpOAuthRateLimitException
     */
    public function consume(Request $request): void
    {
        $limiter = $this->createKey($request) |> $this->rateLimiterFactory->create(...);
        try {
            $rateLimit = $limiter->consume();
        } catch (LockAcquiringException|LockReleasingException $exception) {
            // The lock usually lives in the Redis of the OAuth requests and tokens: the request goes on, so the flow
            // answers its own 503 with Retry-After instead of a 500 from here. A storage error never gets here with
            // CacheStorage: its cache pool logs the error itself and the limiter counts from zero.
            $this->logger->warning(self::LOG_MESSAGE_LIMITER_UNAVAILABLE, ['exception' => $exception]);

            return;
        }
        if ($rateLimit->isAccepted()) {
            return;
        }

        throw new McpOAuthRateLimitException(max(0, $rateLimit->getRetryAfter()->getTimestamp() - time()));
    }

    /**
     * Shares the limit of the OAuth requests under its own key, so refused tokens never take requests from the flow.
     */
    public function isAcceptedForTokenFailureLog(Request $request): bool
    {
        $key = $this->createKey($request);
        $limiter = $this->rateLimiterFactory->create(null === $key ? null : self::TOKEN_FAILURE_LOG_KEY_PREFIX . $key);
        try {
            return $limiter->consume()->isAccepted();
        } catch (LockAcquiringException|LockReleasingException) {
            // consume() lets the request through in the same case, so the refusal is logged rather than lost.
            return true;
        }
    }

    private function createKey(Request $request): ?string
    {
        $clientIp = $request->getClientIp();
        if (null === $clientIp) {
            return null;
        }

        return IpUtils::anonymize(ip: $clientIp, v4Bytes: self::IPV4_ANONYMIZED_BYTES, v6Bytes: self::IPV6_ANONYMIZED_BYTES);
    }
}
