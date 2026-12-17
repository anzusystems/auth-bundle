<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Entity;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ApiAlertRepository::class)]
#[ORM\Table(name: 'api_alert')]
#[ORM\Index(name: 'IDX_credentialType_credentialId_rule_status', fields: ['credentialType', 'credentialId', 'rule', 'status'])]
#[ORM\Index(name: 'IDX_status_lastSeenAt', fields: ['status', 'lastSeenAt'])]
#[ORM\Index(name: 'IDX_channel_lastSeenAt', fields: ['channel', 'lastSeenAt'])]
final class ApiAlert extends AbstractApiAlert
{
}
