<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Entity;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ApiAlertRuleSettingRepository::class)]
#[ORM\Table(name: 'api_alert_rule_setting')]
#[ORM\UniqueConstraint(name: 'UNIQ_channel_rule', fields: ['channel', 'rule'])]
final class ApiAlertRuleSetting extends AbstractApiAlertRuleSetting
{
}
