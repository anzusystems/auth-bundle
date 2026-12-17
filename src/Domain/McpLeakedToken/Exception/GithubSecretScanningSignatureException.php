<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception;

use AnzuSystems\Contracts\Exception\AnzuException;

final class GithubSecretScanningSignatureException extends AnzuException
{
    public const string MESSAGE = 'The signature of the GitHub secret scanning report is not valid.';

    public function __construct()
    {
        parent::__construct(self::MESSAGE);
    }
}
