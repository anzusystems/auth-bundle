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
     * @return array<string, array{old: int|bool, new: int|bool}>
     */
    public function listChanges(self $new): array
    {
        $values = [];
        foreach ($this->params as $name => $old) {
            $values[$name] = ['old' => $old, 'new' => $new->getParamByName($name)];
        }
        $values[self::CHANGE_OWNER_NOTIFY] = ['old' => $this->ownerNotify, 'new' => $new->ownerNotify];
        $values[self::CHANGE_AUTO_DISCONNECT] = ['old' => $this->autoDisconnect, 'new' => $new->autoDisconnect];

        return array_filter($values, static fn (array $change): bool => $change['old'] !== $change['new']);
    }

    private function getParamByName(string $name): int
    {
        return $this->params[$name] ?? throw new LogicException(sprintf('Rule "%s" has no parameter "%s".', $this->code, $name));
    }
}
