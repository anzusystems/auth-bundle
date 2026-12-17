<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\CustomFilter;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertApiParamsResolver;
use AnzuSystems\CommonBundle\ApiFilter\CustomFilterInterface;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Doctrine\ORM\QueryBuilder;

final readonly class ApiAlertOwnerConfirmedFilter implements CustomFilterInterface
{
    public function apply(QueryBuilder $dqb, string $field, string|int $value): QueryBuilder
    {
        if (StringHelper::isNotSame(ApiAlertApiParamsResolver::FIELD_OWNER_CONFIRMED, $field)) {
            return $dqb;
        }
        if (filter_var($value, FILTER_VALIDATE_BOOL)) {
            return $dqb->andWhere('t.ownerConfirmedAt IS NOT NULL');
        }

        return $dqb->andWhere('t.ownerConfirmedAt IS NULL');
    }
}
