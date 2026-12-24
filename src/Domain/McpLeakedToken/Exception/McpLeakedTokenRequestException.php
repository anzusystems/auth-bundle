<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception;

use AnzuSystems\Contracts\Exception\AnzuException;

final class McpLeakedTokenRequestException extends AnzuException
{
    public const string MESSAGE = 'The leaked token report is not a valid request.';

    public function __construct()
    {
        parent::__construct(self::MESSAGE);
    }
}
