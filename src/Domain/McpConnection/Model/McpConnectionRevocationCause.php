<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpConnection\Model;

use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\Contracts\Entity\AnzuUser;

final readonly class McpConnectionRevocationCause
{
    private function __construct(
        public ApiLogConnectionOperation $operation,
        public ?int $byUserId = null,
        public ?McpTokenLeak $leak = null,
        public ?string $rule = null,
        public ?int $alertId = null,
    ) {
    }

    /**
     * Without a user the revocation comes from the console.
     */
    public static function createByUser(?AnzuUser $byUser = null): self
    {
        return new self(operation: ApiLogConnectionOperation::Revoked, byUserId: $byUser?->getId());
    }

    public static function createReuse(): self
    {
        return new self(operation: ApiLogConnectionOperation::ReuseRevoked);
    }

    public static function createLeak(McpTokenLeak $leak): self
    {
        return new self(operation: ApiLogConnectionOperation::LeakRevoked, leak: $leak);
    }

    public static function createAuto(string $rule, int $alertId): self
    {
        return new self(operation: ApiLogConnectionOperation::AutoRevoked, rule: $rule, alertId: $alertId);
    }

    /**
     * @return array<string, int|string|null>|null
     */
    public function toApiLogParams(): ?array
    {
        if ($this->leak instanceof McpTokenLeak) {
            return [
                'origin' => $this->leak->origin->value,
                'source' => $this->leak->source,
                'url' => $this->leak->url,
                'tokenKind' => $this->leak->tokenKind->value,
            ];
        }
        if (is_string($this->rule)) {
            return [
                'rule' => $this->rule,
                'alertId' => $this->alertId,
            ];
        }
        if ($this->operation->is(ApiLogConnectionOperation::Revoked)) {
            return ['byUserId' => $this->byUserId];
        }

        return null;
    }
}
