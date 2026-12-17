<?php

declare(strict_types=1);

use AnzuSystems\AuthBundle\Controller\Api\JsonCredentialsAuthController;
use AnzuSystems\AuthBundle\Controller\Api\McpLeakedTokenController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthAuthorizationRequestController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthGrantController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthServerController;
use AnzuSystems\AuthBundle\Controller\Api\OAuth2AuthController;
use AnzuSystems\AuthBundle\Controller\Api\PersonalAccessTokenController;
use AnzuSystems\AuthBundle\Tests\AnzuTestKernel;
use AnzuSystems\AuthBundle\Tests\Data\Controller\McpEndpointController;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

return static function (RoutingConfigurator $routes): void {
    $routes->import(resource: McpOAuthServerController::class, type: 'attribute');
    $routes->import(resource: McpEndpointController::class, type: 'attribute');
    $routes->import(resource: McpLeakedTokenController::class, type: 'attribute');

    foreach ([McpOAuthAuthorizationRequestController::class, McpOAuthGrantController::class, PersonalAccessTokenController::class] as $adminController) {
        $routes->import(resource: $adminController, type: 'attribute');

        // A host that exposes the admin routes behind the firewall of the tokens.
        $routes->import(resource: $adminController, type: 'attribute')
            ->prefix('/token-api')
            ->namePrefix('token_api_');
    }

    $authController = AnzuTestKernel::ENVIRONMENT_OAUTH2 === $routes->env()
        ? OAuth2AuthController::class
        : JsonCredentialsAuthController::class;
    $routes->import(resource: $authController, type: 'attribute')
        ->prefix('/auth');
};
