<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use AnzuSystems\SerializerBundle\Handler\Handlers\EntityIdHandler;
use DateTimeImmutable;

final readonly class ApiAlertRuleDto
{
    /**
     * @param list<ApiAlertRuleParamDto> $params
     */
    public function __construct(
        #[Serialize]
        public string $rule,
        #[Serialize]
        public ApiLogChannel $channel,
        #[Serialize]
        public ApiAlertSeverity $severity,
        #[Serialize]
        public bool $editable,
        #[Serialize(type: ApiAlertRuleParamDto::class)]
        public array $params,
        #[Serialize]
        public bool $ownerNotify,
        #[Serialize]
        public bool $ownerNotifyEditable,
        #[Serialize]
        public bool $ownerNotifyDefault,
        #[Serialize]
        public bool $autoDisconnect,
        #[Serialize]
        public bool $autoDisconnectEditable,
        #[Serialize]
        public ApiAlertRuleCountsDto $counts,
        #[Serialize]
        public ?int $lockingVersion,
        #[Serialize]
        public ?DateTimeImmutable $modifiedAt,
        #[Serialize(handler: EntityIdHandler::class)]
        public ?AnzuUser $modifiedBy,
    ) {
    }
}
