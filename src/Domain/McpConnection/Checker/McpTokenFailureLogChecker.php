<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Checker;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\CommonBundle\Helper\ClientIpHelper;
use AnzuSystems\CommonBundle\Log\RateLimiter\ApiLogRecordLimiter;
use Symfony\Component\HttpFoundation\Request;

final readonly class McpTokenFailureLogChecker
{
    private const string KEY_FORMAT = '%s|%s';

    public function __construct(
        private ApiLogRecordLimiter $apiLogRecordLimiter,
    ) {
    }

    public function isAccepted(?Request $request, McpTokenFailure $failure): bool
    {
        return $this->apiLogRecordLimiter->isAccepted($this->createKey(request: $request, failure: $failure));
    }

    private function createKey(?Request $request, McpTokenFailure $failure): string
    {
        $networkKey = ClientIpHelper::createNetworkKey($request);
        if ($failure->isLimitedByConnection()) {
            return sprintf(self::KEY_FORMAT, $networkKey, $failure->connection->getKey());
        }
        if ($failure->reason->is(McpTokenFailureReason::MissingToken)) {
            return sprintf(self::KEY_FORMAT, $networkKey, $failure->reason->value);
        }

        return $networkKey;
    }
}
