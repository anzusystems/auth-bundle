<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Exception;

use AnzuSystems\Contracts\Exception\AnzuException;
use Throwable;

/**
 * @phpstan-consistent-constructor
 */
class UnsuccessfulUserInfoRequestException extends AnzuException
{
    public static function create(string $message, ?Throwable $previous = null): static
    {
        return new static(message: $message, code: 0, previous: $previous);
    }
}
