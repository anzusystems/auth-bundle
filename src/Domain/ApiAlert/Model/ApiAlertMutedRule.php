<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model;

use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;

final readonly class ApiAlertMutedRule
{
    public function __construct(
        public string $rule,
        public McpAuthMethod $credentialType,
        public int $credentialId,
    ) {
    }

    public function getConnectionKey(): string
    {
        return ApiLogCredential::createKey(type: $this->credentialType, id: $this->credentialId);
    }
}
