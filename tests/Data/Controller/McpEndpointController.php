<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Controller;

use AnzuSystems\AuthBundle\Security\PersonalAccessTokenToolScopeProvider;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\Contracts\Entity\AnzuUser;
use LogicException;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

final class McpEndpointController extends AbstractController
{
    public function __construct(
        private readonly PersonalAccessTokenToolScopeProvider $toolScopeProvider,
    ) {
    }

    #[Route(McpOAuthTestConfiguration::RESOURCE_PATH, name: McpOAuthTestConfiguration::RESOURCE_ROUTE, methods: [Request::METHOD_GET])]
    public function __invoke(): JsonResponse
    {
        $user = $this->getUser();
        if (false === $user instanceof AnzuUser) {
            throw new LogicException('The MCP endpoint runs only for an authenticated user.');
        }
        $toolScope = $this->toolScopeProvider->provideToolScope();

        return new JsonResponse([
            'userId' => $user->getId(),
            'readTools' => $toolScope->readToolNames,
            'writeTools' => $toolScope->writeToolNames,
            'explicitToolNames' => $toolScope->explicitToolNames,
        ]);
    }
}
