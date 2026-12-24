<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertOrder;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use Doctrine\Common\Collections\Order;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\ConstraintValidator;
use Symfony\Component\Validator\Exception\UnexpectedTypeException;

final class ApiAlertOrderValidValidator extends ConstraintValidator
{
    public function validate(mixed $value, Constraint $constraint): void
    {
        if (false === is_array($value)) {
            throw new UnexpectedTypeException($value, 'array');
        }
        if (array_all($value, $this->isValidOrder(...))) {
            return;
        }
        $this->context->buildViolation(ValidationException::ERROR_FIELD_INVALID)->addViolation();
    }

    private function isValidOrder(mixed $direction, int|string $field): bool
    {
        return ApiAlertOrder::tryFrom((string) $field) instanceof ApiAlertOrder
            && is_string($direction)
            && Order::tryFrom(strtoupper($direction)) instanceof Order;
    }
}
