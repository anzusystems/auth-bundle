<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security;

use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnectionProviderInterface;
use LogicException;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

final readonly class McpConnectionProvider implements McpConnectionProviderInterface
{
    public function __construct(
        private TokenStorageInterface $tokenStorage,
    ) {
    }

    public function provideConnection(): ?McpConnection
    {
        $token = $this->tokenStorage->getToken();
        if (null === $token || false === $token->hasAttribute(PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE)) {
            return null;
        }

        $connection = $token->getAttribute(PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE);
        if ($connection instanceof McpConnection) {
            return $connection;
        }

        throw new LogicException(sprintf(
            'The token attribute "%s" must be a %s, "%s" given.',
            PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE,
            McpConnection::class,
            get_debug_type($connection),
        ));
    }
}
