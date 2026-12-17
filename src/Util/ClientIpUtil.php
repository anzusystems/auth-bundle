<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Util;

use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;

final class ClientIpUtil
{
    // A client with IPv6 owns a whole /64 network and could take a new address for every request.
    private const int IPV4_ANONYMIZED_BYTES = 0;
    private const int IPV6_ANONYMIZED_BYTES = 8;

    /**
     * A request without a client IP gets an empty key, so all such requests share one limit.
     */
    public static function createNetworkKey(?Request $request): string
    {
        $clientIp = $request?->getClientIp();
        if (null === $clientIp) {
            return '';
        }

        return IpUtils::anonymize(ip: $clientIp, v4Bytes: self::IPV4_ANONYMIZED_BYTES, v6Bytes: self::IPV6_ANONYMIZED_BYTES);
    }
}
