<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertRuleUpdate;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertRuleSwitch;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\ConstraintValidator;
use Symfony\Component\Validator\Exception\UnexpectedTypeException;

final class ApiAlertRuleUpdateValidValidator extends ConstraintValidator
{
    public const string ERROR_RULE_NOT_EDITABLE = 'api_alert_rule_not_editable';
    public const string PATH_RULE = 'rule';
    public const string PATH_PARAMS = 'params.%s';

    public function __construct(
        private readonly ApiAlertRuleConfigFactory $configFactory,
    ) {
    }

    public function validate(mixed $value, Constraint $constraint): void
    {
        if (false === $value instanceof ApiAlertRuleUpdate) {
            throw new UnexpectedTypeException($value, ApiAlertRuleUpdate::class);
        }
        $rule = $value->rule;
        $update = $value->update;
        $definition = $rule->getDefinition();
        if (false === $definition->isEditable()) {
            $this->addViolation(path: self::PATH_RULE, message: self::ERROR_RULE_NOT_EDITABLE);

            return;
        }
        $this->validateSwitch(switch: $definition->ownerNotify, value: $update->ownerNotify, path: ApiAlertRuleConfig::CHANGE_OWNER_NOTIFY);
        $this->validateSwitch(switch: $definition->autoDisconnect, value: $update->autoDisconnect, path: ApiAlertRuleConfig::CHANGE_AUTO_DISCONNECT);
        $paramsByName = [];
        foreach ($definition->params as $param) {
            $paramsByName[$param->value] = $param;
        }
        $config = $this->configFactory->create(rule: $rule, params: $update->params, ownerNotify: null, autoDisconnect: null);
        $errors = [];
        foreach ($update->params as $name => $paramValue) {
            $errors[$name] = $this->findValueError(param: $paramsByName[$name] ?? null, value: $paramValue);
        }
        foreach ($paramsByName as $name => $param) {
            $errors[$name] ??= $this->findOrderError(param: $param, config: $config);
        }
        foreach (array_filter($errors) as $name => $error) {
            $this->addViolation(path: sprintf(self::PATH_PARAMS, $name), message: $error);
        }
    }

    private function validateSwitch(ApiAlertRuleSwitch $switch, bool $value, string $path): void
    {
        if ($switch->isEditable() || $value === $switch->isOnByDefault()) {
            return;
        }
        $this->addViolation(path: $path, message: ValidationException::ERROR_FIELD_INVALID);
    }

    private function findValueError(?ApiAlertParamInterface $param, mixed $value): ?string
    {
        if (null === $param || false === is_int($value)) {
            return ValidationException::ERROR_FIELD_INVALID;
        }
        $definition = $param->getDefinition();
        if ($value < $definition->min) {
            return ValidationException::ERROR_FIELD_RANGE_MIN;
        }
        if ($value > $definition->max) {
            return ValidationException::ERROR_FIELD_RANGE_MAX;
        }

        return null;
    }

    /**
     * A parameter left out of the update gets its default, which can be at or below the sent value of the lower one.
     */
    private function findOrderError(ApiAlertParamInterface $param, ApiAlertRuleConfig $config): ?string
    {
        $lowerParam = $param->getDefinition()->greaterThan;
        if ($lowerParam instanceof ApiAlertParamInterface && $config->getParam($param) <= $config->getParam($lowerParam)) {
            return ValidationException::ERROR_FIELD_RANGE_MIN;
        }

        return null;
    }

    private function addViolation(string $path, string $message): void
    {
        $this->context->buildViolation($message)
            ->atPath($path)
            ->addViolation()
        ;
    }
}
