<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\SerializerBundle\Attributes\Serialize;

final class ApiAlertRuleUpdateDto
{
    /**
     * Mixed values, so the validator answers error_field_invalid for a value that is not an integer.
     *
     * @var array<array-key, mixed>
     */
    #[Serialize(strategy: Serialize::KEYS_VALUES)]
    public array $params = [];

    #[Serialize]
    public bool $ownerNotify = false;

    #[Serialize]
    public bool $autoDisconnect = false;

    #[Serialize]
    public ?int $lockingVersion = null;
}
