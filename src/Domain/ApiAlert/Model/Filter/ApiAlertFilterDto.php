<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertOrder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints\ApiAlertOrderValid;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Serializer\Handler\Handlers\QueryEnumArrayHandler;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;
use Doctrine\Common\Collections\Order;
use Symfony\Component\Validator\Constraints as Assert;

final class ApiAlertFilterDto extends AbstractApiAlertFilterDto
{
    public const int LIMIT_MIN = 1;
    public const int LIMIT_MAX = 100;
    public const int LIMIT_DEFAULT = 20;

    /**
     * @var list<ApiAlertSeverity>
     */
    #[Serialize(handler: QueryEnumArrayHandler::class, type: ApiAlertSeverity::class)]
    public array $severities = [];

    #[Serialize]
    public ?string $rule = null;

    #[Serialize]
    public ?string $credentialName = null;

    #[Serialize]
    public ?ApiLogChannel $channel = null;

    #[Serialize]
    public ?McpAuthMethod $credentialType = null;

    #[Serialize]
    public ?int $userId = null;

    #[Serialize]
    public ?DateTimeImmutable $lastSeenAtFrom = null;

    #[Serialize]
    public ?DateTimeImmutable $lastSeenAtTo = null;

    #[Serialize]
    #[Assert\Range(notInRangeMessage: ValidationException::ERROR_FIELD_INVALID, min: self::LIMIT_MIN, max: self::LIMIT_MAX)]
    public int $limit = self::LIMIT_DEFAULT;

    #[Serialize]
    #[Assert\PositiveOrZero(message: ValidationException::ERROR_FIELD_RANGE_MIN)]
    public int $offset = 0;

    /**
     * @var array<string, string> an ApiAlertOrder value to asc or desc
     */
    #[Serialize(strategy: Serialize::KEYS_VALUES)]
    #[ApiAlertOrderValid]
    public array $order = [ApiAlertOrder::Default->value => Order::Descending->value];
}
