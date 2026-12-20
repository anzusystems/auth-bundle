<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Repository;

use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Repository\AbstractAnzuRepository;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\ORM\Query;
use Doctrine\Persistence\ManagerRegistry;

/**
 * @extends AbstractAnzuRepository<AbstractApiAlertRuleSetting>
 */
final class ApiAlertRuleSettingRepository extends AbstractAnzuRepository
{
    private const string ALIAS = 'setting';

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
     * @return Collection<string, AbstractApiAlertRuleSetting> by rule code
     */
    public function findAllByChannel(ApiLogChannel $channel): Collection
    {
        /** @var array<string, AbstractApiAlertRuleSetting> $settings */
        $settings = $this->createQueryBuilder(self::ALIAS, self::ALIAS . '.rule')
            ->where(self::ALIAS . '.channel = :channel')
            ->setParameter('channel', $channel)
            ->getQuery()
            ->setHint(Query::HINT_READ_ONLY, true)
            ->getResult()
        ;

        return new ArrayCollection($settings);
    }

    protected function getEntityClass(): string
    {
        return $this->entityClass;
    }
}
