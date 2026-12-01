<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class McpOAuthRateLimiter
{
    public function __construct(
        private RateLimiterFactoryInterface $rateLimiterFactory,
    ) {
    }

    /**
     * @throws McpOAuthRateLimitException
     */
    public function consume(Request $request): void
    {
        $rateLimit = $this->rateLimiterFactory->create($request->getClientIp())->consume();
        if ($rateLimit->isAccepted()) {
            return;
        }

        throw new McpOAuthRateLimitException(max(0, $rateLimit->getRetryAfter()->getTimestamp() - time()));
    }
}
