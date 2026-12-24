<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Manager;

use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\CommonBundle\Domain\AbstractManager;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;

final class ApiAlertRuleSettingManager extends AbstractManager
{
    /**
     * @param class-string<AbstractApiAlertRuleSetting> $entityClass
     */
    public function __construct(
        private readonly string $entityClass,
    ) {
    }

    /**
     * @param array<string, int> $params
     */
    public function create(ApiLogChannel $channel, string $rule, array $params, bool $ownerNotify, bool $autoDisconnect, bool $flush = true): AbstractApiAlertRuleSetting
    {
        $setting = new $this->entityClass()
            ->setChannel($channel)
            ->setRule($rule)
            ->setParams($params)
            ->setOwnerNotify($ownerNotify)
            ->setAutoDisconnect($autoDisconnect)
        ;
        $this->trackCreation($setting);
        $this->entityManager->persist($setting);
        $this->flush($flush);

        return $setting;
    }

    /**
     * @param array<string, int> $params
     */
    public function update(AbstractApiAlertRuleSetting $setting, array $params, bool $ownerNotify, bool $autoDisconnect, bool $flush = true): AbstractApiAlertRuleSetting
    {
        $this->trackModification($setting);
        $setting
            ->setParams($params)
            ->setOwnerNotify($ownerNotify)
            ->setAutoDisconnect($autoDisconnect)
        ;
        $this->flush($flush);

        return $setting;
    }
}
