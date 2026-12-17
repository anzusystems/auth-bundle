<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Exception;

use AnzuSystems\CommonBundle\Log\Model\ApiLogAuthFailure;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class McpTokenAuthenticationException extends AuthenticationException
{
    public function __construct(
        string $message,
        private readonly ?ApiLogAuthFailure $apiLogAuthFailure,
    ) {
        parent::__construct($message);
    }

    public function getApiLogAuthFailure(): ?ApiLogAuthFailure
    {
        return $this->apiLogAuthFailure;
    }
}
