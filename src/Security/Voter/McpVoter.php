<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security\Voter;

use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\CommonBundle\Security\Voter\AbstractVoter;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;

/**
 * @template-extends AbstractVoter<string, null>
 */
final class McpVoter extends AbstractVoter
{
    protected function voteOnAttribute(string $attribute, mixed $subject, TokenInterface $token, ?Vote $vote = null): bool
    {
        // A token scoped to some tools could otherwise approve a connection with every tool of its user.
        if ($token->hasAttribute(PersonalAccessTokenAuthenticator::TOOL_SCOPE_ATTRIBUTE)) {
            return false;
        }

        return parent::voteOnAttribute(attribute: $attribute, subject: $subject, token: $token, vote: $vote);
    }

    protected function resolveAllowOwner(mixed $subject, AnzuUser $user): bool
    {
        // The permissions have no subject: the user always connects for themselves.
        return null === $subject;
    }

    protected function getSupportedPermissions(): array
    {
        return [
            McpPermission::MCP_CONNECT,
            McpPermission::MCP_CONNECT_WITH_WRITE_TOOLS,
            McpPermission::MCP_MANAGE_CONNECTIONS,
        ];
    }
}
