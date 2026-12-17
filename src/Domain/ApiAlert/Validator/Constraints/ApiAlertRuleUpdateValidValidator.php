<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertRuleUpdate;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertParamDefinition;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleSwitch;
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
        $definitions = $rule->getParamDefinitions();
        $ownerNotify = $rule->getOwnerNotify();
        $autoDisconnect = $rule->getAutoDisconnect();
        if (empty($definitions) && false === $ownerNotify->editable && false === $autoDisconnect->editable) {
            $this->addViolation(path: self::PATH_RULE, message: self::ERROR_RULE_NOT_EDITABLE);

            return;
        }
        $this->validateSwitch(switch: $ownerNotify, value: $update->ownerNotify, path: ApiAlertRuleConfig::CHANGE_OWNER_NOTIFY);
        $this->validateSwitch(switch: $autoDisconnect, value: $update->autoDisconnect, path: ApiAlertRuleConfig::CHANGE_AUTO_DISCONNECT);
        $definitionsByName = [];
        foreach ($definitions as $definition) {
            $definitionsByName[$definition->name] = $definition;
        }
        $config = $this->configFactory->create(rule: $rule, params: $update->params, ownerNotify: null, autoDisconnect: null);
        foreach ($update->params as $name => $paramValue) {
            $definition = $definitionsByName[$name] ?? null;
            if (null === $definition || false === is_int($paramValue)) {
                $this->addViolation(path: sprintf(self::PATH_PARAMS, $name), message: ValidationException::ERROR_FIELD_INVALID);

                continue;
            }
            $this->validateParam(definition: $definition, value: $paramValue, config: $config);
        }
    }

    private function validateSwitch(ApiAlertRuleSwitch $switch, bool $value, string $path): void
    {
        if ($switch->editable || $value === $switch->default) {
            return;
        }
        $this->addViolation(path: $path, message: ValidationException::ERROR_FIELD_INVALID);
    }

    private function validateParam(ApiAlertParamDefinition $definition, int $value, ApiAlertRuleConfig $config): void
    {
        $path = sprintf(self::PATH_PARAMS, $definition->name);
        if ($value < $definition->min) {
            $this->addViolation(path: $path, message: ValidationException::ERROR_FIELD_RANGE_MIN);

            return;
        }
        if ($value > $definition->max) {
            $this->addViolation(path: $path, message: ValidationException::ERROR_FIELD_RANGE_MAX);

            return;
        }
        $lowerParam = $definition->greaterThanParam;
        if (is_string($lowerParam) && $value <= $config->getParam($lowerParam)) {
            $this->addViolation(path: $path, message: ValidationException::ERROR_FIELD_RANGE_MIN);
        }
    }

    private function addViolation(string $path, string $message): void
    {
        $this->context->buildViolation($message)
            ->atPath($path)
            ->addViolation()
        ;
    }
}
