<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;
use Symfony\Component\HttpFoundation\Response;

enum McpOAuthPageError: string implements EnumInterface
{
    use BaseEnumTrait;

    case UnsupportedClient = 'unsupportedClient';
    case RequestExpired = 'requestExpired';
    case BrowserMismatch = 'browserMismatch';
    case Unavailable = 'unavailable';
    case TooManyRequests = 'tooManyRequests';

    public const Default = self::RequestExpired;

    public function getStatusCode(): int
    {
        return match ($this) {
            self::Unavailable => Response::HTTP_SERVICE_UNAVAILABLE,
            self::TooManyRequests => Response::HTTP_TOO_MANY_REQUESTS,
            self::UnsupportedClient, self::RequestExpired, self::BrowserMismatch => Response::HTTP_BAD_REQUEST,
        };
    }
}
