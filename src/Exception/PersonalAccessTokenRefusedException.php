<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Exception;

use AnzuSystems\AuthBundle\Model\Enum\PersonalAccessTokenRefusalReason;
use AnzuSystems\Contracts\Exception\AnzuException;

final class PersonalAccessTokenRefusedException extends AnzuException
{
    public function __construct(
        public readonly PersonalAccessTokenRefusalReason $reason,
    ) {
        parent::__construct(sprintf('Personal access token refused: "%s".', $reason->value));
    }
}
