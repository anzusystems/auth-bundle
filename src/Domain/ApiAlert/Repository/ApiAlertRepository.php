<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Repository;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOpenCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleCountsDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertOrder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\ApiAlertFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\ApiAlertMyFilterDto;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\ApiFilter\ApiResponseList;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\CommonBundle\Repository\AbstractAnzuRepository;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\Common\Collections\Order;
use Doctrine\ORM\Query;
use Doctrine\ORM\QueryBuilder;
use Doctrine\Persistence\ManagerRegistry;

/**
 * @extends AbstractAnzuRepository<AbstractApiAlert>
 */
final class ApiAlertRepository extends AbstractAnzuRepository
{
    private const string ALIAS = 'apiAlert';

    private const string PARAMETER_STATE_RESOLUTIONS = 'stateResolutions';
    private const string PARAMETER_STATE_OPEN = 'stateOpen';

    /**
     * @param class-string<AbstractApiAlert> $entityClass
     */
    public function __construct(
        ManagerRegistry $registry,
        private readonly string $entityClass,
        private readonly Validator $validator,
    ) {
        parent::__construct($registry);
    }

    public function findByFilter(ApiAlertFilterDto $filter): ApiResponseList
    {
        $this->validator->validate($filter);
        $queryBuilder = $this->createFilterQueryBuilder($filter);
        $totalCount = (int) (clone $queryBuilder)
            ->select('COUNT(apiAlert.id)')
            ->getQuery()
            ->getSingleScalarResult()
        ;
        foreach ($filter->order as $field => $direction) {
            $queryBuilder->addOrderBy(
                $this->getOrderField(ApiAlertOrder::from((string) $field)),
                Order::from(strtoupper($direction))->value,
            );
        }
        if (false === array_key_exists(ApiAlertOrder::Id->value, $filter->order)) {
            $queryBuilder->addOrderBy($this->getOrderField(ApiAlertOrder::Id), Order::Descending->value);
        }
        $data = $queryBuilder
            ->setFirstResult($filter->offset)
            ->setMaxResults($filter->limit)
            ->getQuery()
            ->setHint(Query::HINT_READ_ONLY, true)
            ->getResult()
        ;

        return new ApiResponseList()
            ->setTotalCount($totalCount)
            ->setData($data)
        ;
    }

    public function findAllVisibleToOwner(AnzuUser $owner, ApiAlertMyFilterDto $filter): ApiResponseList
    {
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
        $data = $this->addStatesCondition(queryBuilder: $queryBuilder, states: $filter->states)
            ->getQuery()
            ->setHint(Query::HINT_READ_ONLY, true)
            ->getResult()
        ;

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

    private function createFilterQueryBuilder(ApiAlertFilterDto $filter): QueryBuilder
    {
        $queryBuilder = $this->addStatesCondition(queryBuilder: $this->createQueryBuilder(self::ALIAS), states: $filter->states);
        if (false === empty($filter->severities)) {
            $queryBuilder
                ->andWhere('apiAlert.severity IN (:severities)')
                ->setParameter('severities', $filter->severities)
            ;
        }
        if (is_string($filter->rule)) {
            $queryBuilder
                ->andWhere('apiAlert.rule = :rule')
                ->setParameter('rule', $filter->rule)
            ;
        }
        if (is_string($filter->credentialName)) {
            $queryBuilder
                ->andWhere('apiAlert.credentialName = :credentialName')
                ->setParameter('credentialName', $filter->credentialName)
            ;
        }
        if ($filter->channel instanceof ApiLogChannel) {
            $queryBuilder
                ->andWhere('apiAlert.channel = :channel')
                ->setParameter('channel', $filter->channel)
            ;
        }
        if ($filter->credentialType instanceof McpAuthMethod) {
            $queryBuilder
                ->andWhere('apiAlert.credentialType = :credentialType')
                ->setParameter('credentialType', $filter->credentialType)
            ;
        }
        if (is_int($filter->userId)) {
            $queryBuilder
                ->andWhere('IDENTITY(apiAlert.user) = :userId')
                ->setParameter('userId', $filter->userId)
            ;
        }
        if ($filter->lastSeenAtFrom instanceof DateTimeImmutable) {
            $queryBuilder
                ->andWhere('apiAlert.lastSeenAt >= :lastSeenAtFrom')
                ->setParameter('lastSeenAtFrom', $filter->lastSeenAtFrom)
            ;
        }
        if ($filter->lastSeenAtTo instanceof DateTimeImmutable) {
            $queryBuilder
                ->andWhere('apiAlert.lastSeenAt <= :lastSeenAtTo')
                ->setParameter('lastSeenAtTo', $filter->lastSeenAtTo)
            ;
        }

        return $queryBuilder;
    }

    private function getOrderField(ApiAlertOrder $order): string
    {
        return match ($order) {
            ApiAlertOrder::LastSeenAt => 'apiAlert.lastSeenAt',
            ApiAlertOrder::Severity => 'apiAlert.severityOrder',
            ApiAlertOrder::Id => 'apiAlert.id',
        };
    }

    /**
     * @param list<ApiAlertState> $states none for every state
     */
    private function addStatesCondition(QueryBuilder $queryBuilder, array $states): QueryBuilder
    {
        if (empty($states)) {
            return $queryBuilder;
        }
        $conditions = [];
        $resolutions = array_map(static fn (ApiAlertState $state): ?ApiAlertResolution => $state->getResolution(), $states)
            |> array_filter(...)
            |> array_values(...);
        if (false === empty($resolutions)) {
            $conditions[] = sprintf('apiAlert.resolution IN (:%s)', self::PARAMETER_STATE_RESOLUTIONS);
            $queryBuilder->setParameter(self::PARAMETER_STATE_RESOLUTIONS, $resolutions);
        }
        if (in_array(needle: ApiAlertState::Open, haystack: $states, strict: true)) {
            $conditions[] = sprintf('apiAlert.status = :%s AND apiAlert.ownerConfirmedAt IS NULL', self::PARAMETER_STATE_OPEN);
            $queryBuilder->setParameter(self::PARAMETER_STATE_OPEN, ApiAlertStatus::Open);
        }
        if (in_array(needle: ApiAlertState::OwnerConfirmed, haystack: $states, strict: true)) {
            $conditions[] = sprintf('apiAlert.status = :%s AND apiAlert.ownerConfirmedAt IS NOT NULL', self::PARAMETER_STATE_OPEN);
            $queryBuilder->setParameter(self::PARAMETER_STATE_OPEN, ApiAlertStatus::Open);
        }

        return $queryBuilder->andWhere($queryBuilder->expr()->orX(...$conditions));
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
                ->setParameter('ids' . $index, $ids)
            ;
        }

        return $queryBuilder->andWhere(implode(' OR ', $conditions));
    }
}
