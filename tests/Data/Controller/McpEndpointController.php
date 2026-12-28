<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Controller;

use AnzuSystems\AuthBundle\Security\PersonalAccessTokenToolScopeProvider;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnectionProviderInterface;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\SerializerBundle\Serializer;
use LogicException;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

final class McpEndpointController extends AbstractController
{
    public function __construct(
        private readonly PersonalAccessTokenToolScopeProvider $toolScopeProvider,
        private readonly McpConnectionProviderInterface $connectionProvider,
        private readonly Serializer $serializer,
    ) {
    }

    #[Route(McpOAuthTestConfiguration::RESOURCE_PATH, name: McpOAuthTestConfiguration::RESOURCE_ROUTE, methods: [Request::METHOD_GET])]
    #[Route(
        McpOAuthTestConfiguration::EXT_PATH_PREFIX . '{' . McpOAuthTestConfiguration::EXT_PARAMETER_IDENTIFIER . '}',
        name: 'test_ext_endpoint',
        methods: [Request::METHOD_GET],
    )]
    public function __invoke(): JsonResponse
    {
        $user = $this->getUser();
        if (false === $user instanceof AnzuUser) {
            throw new LogicException('The MCP endpoint runs only for an authenticated user.');
        }
        $toolScope = $this->toolScopeProvider->provideToolScope();
        $connection = $this->connectionProvider->provideConnection();

        return new JsonResponse([
            'userId' => $user->getId(),
            'readTools' => $toolScope->readToolNames,
            'writeTools' => $toolScope->writeToolNames,
            'explicitToolNames' => $toolScope->explicitToolNames,
            'connection' => $connection instanceof McpConnection ? $this->serializer->toArray($connection) : null,
        ]);
    }
}
