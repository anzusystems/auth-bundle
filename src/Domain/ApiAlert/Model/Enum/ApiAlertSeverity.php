<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum;

use AnzuSystems\Contracts\Model\Enum\BaseEnumTrait;
use AnzuSystems\Contracts\Model\Enum\EnumInterface;

enum ApiAlertSeverity: string implements EnumInterface
{
    use BaseEnumTrait;

    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';

    public const Default = self::Low;

    public function getOrder(): int
    {
        return match ($this) {
            self::High => 3,
            self::Medium => 2,
            self::Low => 1,
        };
    }

    public function isHigherThan(self $other): bool
    {
        return $this->getOrder() > $other->getOrder();
    }
}
