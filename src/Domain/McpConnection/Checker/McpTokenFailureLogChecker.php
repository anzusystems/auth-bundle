<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Checker;

use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\CommonBundle\Helper\ClientIpHelper;
use AnzuSystems\CommonBundle\Log\RateLimiter\ApiLogRecordLimiter;
use Symfony\Component\HttpFoundation\Request;

final readonly class McpTokenFailureLogChecker
{
    public function __construct(
        private ApiLogRecordLimiter $apiLogRecordLimiter,
    ) {
    }

    public function isAccepted(?Request $request, McpTokenFailure $failure): bool
    {
        if ($failure->isLimitedByConnection()) {
            return $this->apiLogRecordLimiter->isAccepted($failure->connection->getKey());
        }

        return $this->apiLogRecordLimiter->isAccepted(ClientIpHelper::createNetworkKey($request));
    }
}
