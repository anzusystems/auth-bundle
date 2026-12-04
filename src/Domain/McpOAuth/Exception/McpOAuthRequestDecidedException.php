<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception;

use AnzuSystems\Contracts\Exception\AnzuException;

final class McpOAuthRequestDecidedException extends AnzuException
{
    public const string ERROR_MESSAGE = 'mcp_oauth_request_decided';

    public function __construct()
    {
        parent::__construct(self::ERROR_MESSAGE);
    }
}
