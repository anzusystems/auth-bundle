<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Repository;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOpenCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleCountsDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\CustomFilter\ApiAlertStateFilter;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertApiParamsResolver;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\ApiFilter\ApiInfiniteResponseList;
use AnzuSystems\CommonBundle\ApiFilter\ApiParams;
use AnzuSystems\CommonBundle\ApiFilter\ApiResponseList;
use AnzuSystems\CommonBundle\ApiFilter\CustomFilterInterface;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Repository\AbstractAnzuRepository;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Closure;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\Common\Collections\Order;
use Doctrine\ORM\Exception\ORMException;
use Doctrine\ORM\Query;
use Doctrine\ORM\QueryBuilder;
use Doctrine\Persistence\ManagerRegistry;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

/**
 * @extends AbstractAnzuRepository<AbstractApiAlert>
 */
final class ApiAlertRepository extends AbstractAnzuRepository
{
    private const string ALIAS = 'apiAlert';

    /**
     * @param class-string<AbstractApiAlert> $entityClass
     */
    public function __construct(
        ManagerRegistry $registry,
        private readonly ApiAlertApiParamsResolver $apiParamsResolver,
        private readonly string $entityClass,
    ) {
        parent::__construct($registry);
    }

    /**
     * @throws ORMException
     */
    public function findByApiParams(
        ApiParams $apiParams,
        ?CustomFilterInterface $customFilter = null,
        array $customFilters = [],
        array $customOrders = [],
        array $customInnerFilters = [],
        array $fieldCallbacks = [],
        ?string $objectClass = null,
        ?Closure $mapDataFn = null,
    ): ApiResponseList {
        return parent::findByApiParams(
            apiParams: $this->apiParamsResolver->resolve($apiParams),
            customFilters: [...$customFilters, new ApiAlertStateFilter($this->apiParamsResolver)],
            customOrders: $customOrders,
            customInnerFilters: $customInnerFilters,
            fieldCallbacks: $fieldCallbacks,
            objectClass: $objectClass,
            mapDataFn: $mapDataFn,
        );
    }

    /**
     * @throws ORMException
     */
    public function findByApiParamsWithInfiniteListing(
        ApiParams $apiParams,
        ?CustomFilterInterface $customFilter = null,
        array $customFilters = [],
        array $customOrders = [],
        array $customInnerFilters = [],
        array $fieldCallbacks = [],
        ?string $objectClass = null,
        ?Closure $mapDataFn = null,
    ): ApiInfiniteResponseList {
        return parent::findByApiParamsWithInfiniteListing(
            apiParams: $this->apiParamsResolver->resolve($apiParams),
            customFilters: [...$customFilters, new ApiAlertStateFilter($this->apiParamsResolver)],
            customOrders: $customOrders,
            customInnerFilters: $customInnerFilters,
            fieldCallbacks: $fieldCallbacks,
            objectClass: $objectClass,
            mapDataFn: $mapDataFn,
        );
    }

    /**
     * @throws BadRequestHttpException
     */
    public function findAllVisibleToOwner(AnzuUser $owner, ApiParams $apiParams): ApiResponseList
    {
        $states = $this->apiParamsResolver->resolveOwnerStates($apiParams);
        $queryBuilder = $this->createQueryBuilder(self::ALIAS)
            ->where('apiAlert.user = :owner')
            ->andWhere('apiAlert.ownerNotifiedAt IS NOT NULL')
            ->andWhere('apiAlert.lastSeenAt >= :since')
            ->setParameter('owner', $owner)
            ->setParameter('since', AnzuApp::date()->modify(sprintf('-%d days', AbstractApiAlert::OWNER_VISIBLE_DAYS)))
            ->orderBy('apiAlert.lastSeenAt', Order::Descending->value)
            ->addOrderBy('apiAlert.id', Order::Descending->value)
            ->setMaxResults(AbstractApiAlert::OWNER_LIST_LIMIT)
        ;
        if (false === empty($states)) {
            new ApiAlertStateFilter($this->apiParamsResolver)->applyStates(dqb: $queryBuilder, states: $states);
        }
        $data = $queryBuilder->getQuery()->getResult();

        return new ApiResponseList()
            ->setTotalCount(count($data))
            ->setData($data)
        ;
    }

    public function countOpenBySeverity(ApiLogChannel $channel): ApiAlertOpenCounts
    {
        $counts = [];
        $rows = $this->createQueryBuilder(self::ALIAS)
            ->select('apiAlert.severity AS severity')
            ->addSelect('COUNT(apiAlert.id) AS alerts')
            ->where('apiAlert.status = :status')
            ->andWhere('apiAlert.channel = :channel')
            ->setParameter('status', ApiAlertStatus::Open)
            ->setParameter('channel', $channel)
            ->groupBy('apiAlert.severity')
            ->getQuery()
            ->getArrayResult()
        ;
        foreach ($rows as $row) {
            $counts[$row['severity']->value] = (int) $row['alerts'];
        }

        return new ApiAlertOpenCounts(
            high: $counts[ApiAlertSeverity::High->value] ?? 0,
            medium: $counts[ApiAlertSeverity::Medium->value] ?? 0,
            low: $counts[ApiAlertSeverity::Low->value] ?? 0,
        );
    }

    /**
     * @param list<McpConnection> $connections
     *
     * @return Collection<int, AbstractApiAlert>
     */
    public function findAllOpenByConnections(array $connections): Collection
    {
        if (empty($connections)) {
            return new ArrayCollection();
        }
        $queryBuilder = $this->createQueryBuilder(self::ALIAS)
            ->where('apiAlert.status = :status')
            ->setParameter('status', ApiAlertStatus::Open)
        ;

        return new ArrayCollection(
            $this->addConnectionsCondition(queryBuilder: $queryBuilder, connections: $connections)
                ->getQuery()
                ->getResult()
        );
    }

    /**
     * @param list<McpConnection> $connections
     *
     * @return list<array{rule: string, credentialType: McpAuthMethod, credentialId: int}>
     */
    public function findMutedRulesByConnections(array $connections, DateTimeImmutable $since): array
    {
        if (empty($connections)) {
            return [];
        }
        $queryBuilder = $this->createQueryBuilder(self::ALIAS)
            ->select('DISTINCT apiAlert.rule AS rule')
            ->addSelect('apiAlert.credentialType AS credentialType')
            ->addSelect('apiAlert.credentialId AS credentialId')
            ->where('apiAlert.status = :status')
            ->andWhere('apiAlert.resolution = :resolution')
            ->andWhere('apiAlert.resolvedAt >= :since')
            ->setParameter('status', ApiAlertStatus::Resolved)
            ->setParameter('resolution', ApiAlertResolution::Ok)
            ->setParameter('since', $since)
        ;

        return array_map(
            static fn (array $row): array => [
                'rule' => (string) $row['rule'],
                'credentialType' => $row['credentialType'],
                'credentialId' => (int) $row['credentialId'],
            ],
            $this->addConnectionsCondition(queryBuilder: $queryBuilder, connections: $connections)
                ->getQuery()
                ->getArrayResult(),
        );
    }

    /**
     * @return Collection<int, AbstractApiAlert>
     */
    public function findAllOpenByConnection(McpConnection $connection): Collection
    {
        return $this->findAllOpenByConnections([$connection]);
    }

    public function existsByRuleAndConnection(string $rule, McpConnection $connection): bool
    {
        return $this->count([
            'rule' => $rule,
            'credentialType' => $connection->authMethod,
            'credentialId' => $connection->id,
        ]) > 0;
    }

    /**
     * @return Collection<string, ApiAlertRuleCountsDto> by rule code
     */
    public function findRuleCountsSince(ApiLogChannel $channel, DateTimeImmutable $since): Collection
    {
        $rows = $this->createQueryBuilder(self::ALIAS)
            ->select('apiAlert.rule AS rule')
            ->addSelect('COUNT(apiAlert.id) AS alerts')
            ->addSelect('SUM(CASE WHEN apiAlert.resolution = :ok THEN 1 ELSE 0 END) AS ok')
            ->addSelect('SUM(CASE WHEN apiAlert.resolution IN (:disconnected) THEN 1 ELSE 0 END) AS disconnected')
            ->addSelect('SUM(CASE WHEN apiAlert.ownerConfirmedAt IS NOT NULL THEN 1 ELSE 0 END) AS ownerConfirmed')
            ->where('apiAlert.channel = :channel')
            ->andWhere('apiAlert.lastSeenAt >= :since')
            ->setParameter('ok', ApiAlertResolution::Ok)
            ->setParameter('disconnected', [ApiAlertResolution::Disconnected, ApiAlertResolution::AutoDisconnected])
            ->setParameter('channel', $channel)
            ->setParameter('since', $since)
            ->groupBy('apiAlert.rule')
            ->getQuery()
            ->setHint(Query::HINT_READ_ONLY, true)
            ->getArrayResult()
        ;
        $counts = new ArrayCollection();
        foreach ($rows as $row) {
            $counts->set((string) $row['rule'], new ApiAlertRuleCountsDto(
                alerts: (int) $row['alerts'],
                ok: (int) $row['ok'],
                disconnected: (int) $row['disconnected'],
                ownerConfirmed: (int) $row['ownerConfirmed'],
            ));
        }

        return $counts;
    }

    protected function getEntityClass(): string
    {
        return $this->entityClass;
    }

    /**
     * The connections of both types share the id range, so the condition is built per type.
     *
     * @param non-empty-list<McpConnection> $connections
     */
    private function addConnectionsCondition(QueryBuilder $queryBuilder, array $connections): QueryBuilder
    {
        $idsByType = [];
        foreach ($connections as $connection) {
            $idsByType[$connection->authMethod->value][] = $connection->id;
        }
        $conditions = [];
        foreach ($idsByType as $type => $ids) {
            $index = count($conditions);
            $conditions[] = sprintf('(apiAlert.credentialType = :type%1$d AND apiAlert.credentialId IN (:ids%1$d))', $index);
            $queryBuilder
                ->setParameter('type' . $index, $type)
                ->setParameter('ids' . $index, array_values(array_unique($ids)))
            ;
        }

        return $queryBuilder->andWhere(implode(' OR ', $conditions));
    }
}
