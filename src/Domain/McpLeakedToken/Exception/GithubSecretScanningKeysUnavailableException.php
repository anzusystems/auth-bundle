<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception;

use AnzuSystems\Contracts\Exception\AnzuException;

final class GithubSecretScanningKeysUnavailableException extends AnzuException
{
    public const string MESSAGE = 'The public keys of GitHub secret scanning are unavailable.';

    public function __construct()
    {
        parent::__construct(self::MESSAGE);
    }
}
