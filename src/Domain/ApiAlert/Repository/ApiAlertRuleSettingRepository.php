<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Repository;

use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Repository\AbstractAnzuRepository;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\Persistence\ManagerRegistry;

/**
 * @extends AbstractAnzuRepository<AbstractApiAlertRuleSetting>
 */
final class ApiAlertRuleSettingRepository extends AbstractAnzuRepository
{
    /**
     * @param class-string<AbstractApiAlertRuleSetting> $entityClass
     */
    public function __construct(
        ManagerRegistry $registry,
        private readonly string $entityClass,
    ) {
        parent::__construct($registry);
    }

    public function findOneByChannelAndRule(ApiLogChannel $channel, string $rule): ?AbstractApiAlertRuleSetting
    {
        return $this->findOneBy([
            'channel' => $channel,
            'rule' => $rule,
        ]);
    }

    /**
     * @return Collection<int, AbstractApiAlertRuleSetting>
     */
    public function findAllByChannel(ApiLogChannel $channel): Collection
    {
        return new ArrayCollection($this->findBy(['channel' => $channel]));
    }

    protected function getEntityClass(): string
    {
        return $this->entityClass;
    }
}
