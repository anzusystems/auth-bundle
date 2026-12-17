<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Entity;

use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\Entity\Interfaces\IdentifiableInterface;
use AnzuSystems\Contracts\Entity\Interfaces\TimeTrackingInterface;
use AnzuSystems\Contracts\Entity\Interfaces\UserTrackingInterface;
use AnzuSystems\Contracts\Entity\Traits\IdentityIntTrait;
use AnzuSystems\Contracts\Entity\Traits\TimeTrackingTrait;
use AnzuSystems\Contracts\Entity\Traits\UserTrackingTrait;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\MappedSuperclass]
abstract class AbstractApiAlertRuleSetting implements IdentifiableInterface, TimeTrackingInterface, UserTrackingInterface
{
    use IdentityIntTrait;
    use TimeTrackingTrait;
    use UserTrackingTrait;

    #[ORM\Column(enumType: ApiLogChannel::class)]
    protected ApiLogChannel $channel = ApiLogChannel::Default;

    #[ORM\Column(type: Types::STRING, length: AbstractApiAlert::RULE_MAX_LENGTH)]
    protected string $rule = '';

    /**
     * @var array<string, int>
     */
    #[ORM\Column(type: Types::JSON)]
    protected array $params = [];

    #[ORM\Column(type: Types::BOOLEAN)]
    protected bool $ownerNotify = false;

    #[ORM\Column(type: Types::BOOLEAN)]
    protected bool $autoDisconnect = false;

    #[ORM\Version]
    #[ORM\Column(type: Types::INTEGER, options: ['default' => 1])]
    protected int $lockingVersion = 1;

    // @phpstan-ignore doctrine.finalConstructor (ApiAlertRuleSettingManager instantiates the configured class-string without arguments)
    final public function __construct()
    {
    }

    public function getChannel(): ApiLogChannel
    {
        return $this->channel;
    }

    public function setChannel(ApiLogChannel $channel): static
    {
        $this->channel = $channel;

        return $this;
    }

    public function getRule(): string
    {
        return $this->rule;
    }

    public function setRule(string $rule): static
    {
        $this->rule = $rule;

        return $this;
    }

    /**
     * @return array<string, int>
     */
    public function getParams(): array
    {
        return $this->params;
    }

    /**
     * @param array<string, int> $params
     */
    public function setParams(array $params): static
    {
        $this->params = $params;

        return $this;
    }

    public function isOwnerNotify(): bool
    {
        return $this->ownerNotify;
    }

    public function setOwnerNotify(bool $ownerNotify): static
    {
        $this->ownerNotify = $ownerNotify;

        return $this;
    }

    public function isAutoDisconnect(): bool
    {
        return $this->autoDisconnect;
    }

    public function setAutoDisconnect(bool $autoDisconnect): static
    {
        $this->autoDisconnect = $autoDisconnect;

        return $this;
    }

    public function getLockingVersion(): int
    {
        return $this->lockingVersion;
    }
}
