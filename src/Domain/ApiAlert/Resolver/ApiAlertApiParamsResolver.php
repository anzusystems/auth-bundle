<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\CommonBundle\ApiFilter\ApiParams;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use BackedEnum;
use DateTimeImmutable;
use Exception;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

/**
 * The list of alerts accepts only the filters and orders of the admin API; another field or value answers 400.
 */
final readonly class ApiAlertApiParamsResolver
{
    public const string FIELD_STATUS = 'status';
    public const string FIELD_STATE = 'state';
    public const string FIELD_SEVERITY = 'severity';
    public const string FIELD_SEVERITY_ORDER = 'severityOrder';
    public const string FIELD_RULE = 'rule';
    public const string FIELD_CHANNEL = 'channel';
    public const string FIELD_CREDENTIAL_TYPE = 'credentialType';
    public const string FIELD_CREDENTIAL_NAME = 'credentialName';
    public const string FIELD_USER = 'user';
    public const string FIELD_LAST_SEEN_AT = 'lastSeenAt';
    public const string FIELD_ID = 'id';

    public const array FILTERS = [
        self::FIELD_STATUS,
        self::FIELD_STATE,
        self::FIELD_SEVERITY,
        self::FIELD_RULE,
        self::FIELD_CHANNEL,
        self::FIELD_CREDENTIAL_TYPE,
        self::FIELD_CREDENTIAL_NAME,
        self::FIELD_USER,
        self::FIELD_LAST_SEEN_AT,
    ];
    public const array ORDERS = [
        self::FIELD_LAST_SEEN_AT,
        self::FIELD_SEVERITY,
        self::FIELD_ID,
    ];

    private const array FILTER_VARIANTS = [
        ApiParams::FILTER_EQ,
        ApiParams::FILTER_NEQ,
        ApiParams::FILTER_IN,
        ApiParams::FILTER_NIN,
        ApiParams::FILTER_GT,
        ApiParams::FILTER_GTE,
        ApiParams::FILTER_LT,
        ApiParams::FILTER_LTE,
    ];
    private const array STATE_FILTER_VARIANTS = [
        ApiParams::FILTER_EQ,
        ApiParams::FILTER_IN,
    ];
    private const array ORDER_DIRECTIONS = ['asc', 'desc'];
    private const array ENUM_FIELDS = [
        self::FIELD_STATUS => ApiAlertStatus::class,
        self::FIELD_STATE => ApiAlertState::class,
        self::FIELD_SEVERITY => ApiAlertSeverity::class,
        self::FIELD_CHANNEL => ApiLogChannel::class,
        self::FIELD_CREDENTIAL_TYPE => McpAuthMethod::class,
    ];
    private const string VALUE_SEPARATOR = ',';

    /**
     * Returns a copy: the state goes to the custom filter and the order by severity to the stored severity order.
     *
     * @throws BadRequestHttpException
     */
    public function resolve(ApiParams $apiParams): ApiParams
    {
        $filter = [];
        foreach ($apiParams->getFilter() as $variant => $fields) {
            if (false === is_array($fields)) {
                throw $this->createBadRequestException((string) $variant);
            }
            foreach ($fields as $field => $value) {
                $this->assertFilter(variant: (string) $variant, field: (string) $field, value: $value);
                if (StringHelper::isSame(self::FIELD_STATE, (string) $field)) {
                    if (isset($filter[ApiParams::FILTER_CUSTOM][$field])) {
                        throw $this->createBadRequestException((string) $field);
                    }
                    $filter[ApiParams::FILTER_CUSTOM][$field] = $value;

                    continue;
                }
                $filter[$variant][$field] = $value;
            }
        }
        $order = [];
        foreach ($apiParams->getOrder() as $field => $direction) {
            $this->assertOrder(field: (string) $field, direction: $direction);
            $order[StringHelper::isSame(self::FIELD_SEVERITY, (string) $field) ? self::FIELD_SEVERITY_ORDER : $field] = $direction;
        }

        return (clone $apiParams)
            ->setFilter($filter)
            ->setOrder($order)
        ;
    }

    /**
     * The list of the owner keeps its order and limit, so it reads only the state filter.
     *
     * @return list<ApiAlertState> none for every state
     *
     * @throws BadRequestHttpException
     */
    public function resolveOwnerStates(ApiParams $apiParams): array
    {
        $states = null;
        foreach ($apiParams->getFilter() as $variant => $fields) {
            if (false === is_array($fields)) {
                throw $this->createBadRequestException((string) $variant);
            }
            foreach ($fields as $field => $value) {
                if (StringHelper::isNotSame(self::FIELD_STATE, (string) $field) || is_array($states)) {
                    throw $this->createBadRequestException((string) $field);
                }
                $this->assertFilter(variant: (string) $variant, field: (string) $field, value: $value);
                $states = $this->resolveStates((string) $value);
            }
        }

        return $states ?? [];
    }

    /**
     * @return list<ApiAlertState>
     */
    public function resolveStates(string $value): array
    {
        return array_map(ApiAlertState::from(...), explode(self::VALUE_SEPARATOR, $value));
    }

    private function assertFilter(string $variant, string $field, mixed $value): void
    {
        if (false === in_array(needle: $field, haystack: self::FILTERS, strict: true)
            || false === in_array(needle: $variant, haystack: self::FILTER_VARIANTS, strict: true)
            || (StringHelper::isSame(self::FIELD_STATE, $field) && false === in_array(needle: $variant, haystack: self::STATE_FILTER_VARIANTS, strict: true))
            || false === is_string($value)
            || false === $this->isValidValue(variant: $variant, field: $field, value: $value)
        ) {
            throw $this->createBadRequestException($field);
        }
    }

    private function isValidValue(string $variant, string $field, string $value): bool
    {
        $values = in_array(needle: $variant, haystack: ApiParams::ARRAY_FILTERS, strict: true)
            ? explode(self::VALUE_SEPARATOR, $value)
            : [$value];

        return array_all($values, fn (string $item): bool => $this->isValidItem(field: $field, value: $item));
    }

    private function isValidItem(string $field, string $value): bool
    {
        $enumClass = self::ENUM_FIELDS[$field] ?? null;
        if (is_string($enumClass)) {
            /** @var class-string<BackedEnum> $enumClass */
            return $enumClass::tryFrom($value) instanceof BackedEnum;
        }

        return match ($field) {
            self::FIELD_USER => ctype_digit($value),
            self::FIELD_LAST_SEEN_AT => $this->isDate($value),
            default => true,
        };
    }

    private function isDate(string $value): bool
    {
        try {
            new DateTimeImmutable($value);
        } catch (Exception) {
            return false;
        }

        return true;
    }

    private function assertOrder(string $field, mixed $direction): void
    {
        if (false === in_array(needle: $field, haystack: self::ORDERS, strict: true)
            || false === is_string($direction)
            || false === in_array(needle: strtolower($direction), haystack: self::ORDER_DIRECTIONS, strict: true)
        ) {
            throw $this->createBadRequestException($field);
        }
    }

    private function createBadRequestException(string $field): BadRequestHttpException
    {
        return new BadRequestHttpException(sprintf('The list of API alerts does not accept "%s" with this value.', $field));
    }
}
