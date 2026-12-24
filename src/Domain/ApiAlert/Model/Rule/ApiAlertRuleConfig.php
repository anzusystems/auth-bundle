<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule;

use AnzuSystems\AuthBundle\Contracts\ApiAlertParamInterface;
use LogicException;

final readonly class ApiAlertRuleConfig
{
    public const string CHANGE_OWNER_NOTIFY = 'ownerNotify';
    public const string CHANGE_AUTO_DISCONNECT = 'autoDisconnect';

    /**
     * @param array<string, int> $params
     */
    public function __construct(
        public string $code,
        public array $params,
        public bool $ownerNotify,
        public bool $autoDisconnect,
    ) {
    }

    public function getParam(ApiAlertParamInterface $param): int
    {
        return $this->getParamByName($param->value);
    }

    /**
     * @return list<ApiAlertRuleChange>
     */
    public function listChanges(self $new): array
    {
        $changes = [];
        foreach ($this->params as $name => $old) {
            $changes[] = new ApiAlertRuleChange(name: $name, old: $old, new: $new->getParamByName($name));
        }
        $changes[] = new ApiAlertRuleChange(name: self::CHANGE_OWNER_NOTIFY, old: $this->ownerNotify, new: $new->ownerNotify);
        $changes[] = new ApiAlertRuleChange(name: self::CHANGE_AUTO_DISCONNECT, old: $this->autoDisconnect, new: $new->autoDisconnect);

        return array_filter($changes, static fn (ApiAlertRuleChange $change): bool => $change->old !== $change->new)
            |> array_values(...);
    }

    private function getParamByName(string $name): int
    {
        return $this->params[$name] ?? throw new LogicException(sprintf('Rule "%s" has no parameter "%s".', $this->code, $name));
    }
}
