<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Entity;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: McpOAuthGrantRepository::class)]
#[ORM\Table(name: 'mcp_oauth_grant')]
#[ORM\Index(name: 'IDX_user_revokedAt', fields: ['user', 'revokedAt'])]
#[ORM\Index(name: 'IDX_revokedAt_expiresAt', fields: ['revokedAt', 'expiresAt'])]
final class McpOAuthGrant extends AbstractMcpOAuthGrant
{
}
