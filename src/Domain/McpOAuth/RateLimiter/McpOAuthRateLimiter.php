<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Lock\Exception\LockAcquiringException;
use Symfony\Component\Lock\Exception\LockReleasingException;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class McpOAuthRateLimiter
{
    public const string LOG_MESSAGE_LIMITER_UNAVAILABLE = 'MCP OAuth rate limit skipped: the lock of the rate limiter is unavailable.';

    // A client with IPv6 owns a whole /64 network and could take a new address for every request.
    private const int IPV4_ANONYMIZED_BYTES = 0;
    private const int IPV6_ANONYMIZED_BYTES = 8;

    public function __construct(
        private RateLimiterFactoryInterface $rateLimiterFactory,
        private LoggerInterface $logger,
        private ?RateLimiterFactoryInterface $authFailureLogRateLimiterFactory = null,
        private ?RateLimiterFactoryInterface $authFailureLogConnectionRateLimiterFactory = null,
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

    public function isAcceptedForTokenFailureLog(?Request $request, McpTokenFailure $failure): bool
    {
        if ($failure->isLimitedByConnection()) {
            return null === $this->authFailureLogConnectionRateLimiterFactory
                || $this->isAccepted(
                    rateLimiterFactory: $this->authFailureLogConnectionRateLimiterFactory,
                    key: ApiLogCredential::createKey(type: $failure->connection->authMethod, id: $failure->connection->id),
                );
        }

        return $this->authFailureLogRateLimiterFactory instanceof RateLimiterFactoryInterface
            && $this->isAccepted(rateLimiterFactory: $this->authFailureLogRateLimiterFactory, key: $this->createKey($request));
    }

    private function isAccepted(RateLimiterFactoryInterface $rateLimiterFactory, ?string $key): bool
    {
        try {
            return $rateLimiterFactory->create($key)->consume()->isAccepted();
        } catch (LockAcquiringException|LockReleasingException) {
            return true;
        }
    }

    private function createKey(?Request $request): ?string
    {
        $clientIp = $request?->getClientIp();
        if (null === $clientIp) {
            return null;
        }

        return IpUtils::anonymize(ip: $clientIp, v4Bytes: self::IPV4_ANONYMIZED_BYTES, v6Bytes: self::IPV6_ANONYMIZED_BYTES);
    }
}
