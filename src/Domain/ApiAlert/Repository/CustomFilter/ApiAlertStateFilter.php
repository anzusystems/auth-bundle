<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\CustomFilter;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertApiParamsResolver;
use AnzuSystems\CommonBundle\ApiFilter\CustomFilterInterface;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Doctrine\ORM\QueryBuilder;

final readonly class ApiAlertStateFilter implements CustomFilterInterface
{
    private const string PARAMETER_RESOLUTIONS = 'stateResolutions';

    public function __construct(
        private ApiAlertApiParamsResolver $apiParamsResolver,
    ) {
    }

    public function apply(QueryBuilder $dqb, string $field, string|int $value): QueryBuilder
    {
        if (StringHelper::isNotSame(ApiAlertApiParamsResolver::FIELD_STATE, $field)) {
            return $dqb;
        }

        return $this->applyStates(dqb: $dqb, states: $this->apiParamsResolver->resolveStates((string) $value));
    }

    /**
     * @param list<ApiAlertState> $states
     */
    public function applyStates(QueryBuilder $dqb, array $states): QueryBuilder
    {
        $alias = $dqb->getRootAliases()[0];
        $conditions = [];
        $resolutions = array_map(static fn (ApiAlertState $state): ?ApiAlertResolution => $state->getResolution(), $states)
            |> array_filter(...)
            |> array_values(...);
        if (false === empty($resolutions)) {
            $conditions[] = sprintf('%s.resolution IN (:%s)', $alias, self::PARAMETER_RESOLUTIONS);
            $dqb->setParameter(self::PARAMETER_RESOLUTIONS, $resolutions);
        }
        if (in_array(needle: ApiAlertState::Open, haystack: $states, strict: true)) {
            $conditions[] = sprintf('%1$s.resolution IS NULL AND %1$s.ownerConfirmedAt IS NULL', $alias);
        }
        if (in_array(needle: ApiAlertState::OwnerConfirmed, haystack: $states, strict: true)) {
            $conditions[] = sprintf('%1$s.resolution IS NULL AND %1$s.ownerConfirmedAt IS NOT NULL', $alias);
        }

        return $dqb->andWhere($dqb->expr()->orX(...$conditions));
    }
}
