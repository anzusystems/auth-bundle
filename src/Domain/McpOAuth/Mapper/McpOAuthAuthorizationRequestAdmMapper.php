<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Mapper;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationRequestAdmDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationRequestDto;

final readonly class McpOAuthAuthorizationRequestAdmMapper
{
    public function __construct(
        private McpOAuthRedirectUriChecker $redirectUriChecker,
        private McpOAuthConfiguration $configuration,
    ) {
    }

    public function map(McpOAuthAuthorizationRequestDto $request): McpOAuthAuthorizationRequestAdmDto
    {
        return new McpOAuthAuthorizationRequestAdmDto(
            requestId: $request->requestId,
            clientId: $request->clientId,
            clientName: $request->clientName,
            clientHost: (string) parse_url(
                $this->configuration->findRegisteredClient($request->clientId) instanceof McpOAuthRegisteredClient
                    ? $request->redirectUri
                    : $request->clientId,
                PHP_URL_HOST,
            ),
            redirectUriHost: (string) parse_url($request->redirectUri, PHP_URL_HOST),
            redirectUriLoopback: $this->redirectUriChecker->isLoopback($request->redirectUri),
            expiresAt: $request->expiresAt,
        );
    }
}
