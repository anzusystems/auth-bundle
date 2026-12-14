<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Provider;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthProtectedResourceMetadataDto;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class McpOAuthServerMetadataProvider
{
    public const string ROUTE_PROTECTED_RESOURCE = 'auth_mcp_oauth_protected_resource';
    public const string ROUTE_PROTECTED_RESOURCE_PATH = 'auth_mcp_oauth_protected_resource_path';
    public const string ROUTE_AUTHORIZE = 'auth_mcp_oauth_authorize';
    public const string ROUTE_AUTHORIZE_COMPLETE = 'auth_mcp_oauth_authorize_complete';
    public const string ROUTE_TOKEN = 'auth_mcp_oauth_token';
    public const string ROUTE_REGISTER = 'auth_mcp_oauth_register';
    public const string QUERY_REQUEST = 'request';
    public const string QUERY_APPROVAL = 'approval';

    private const string PATH_SEPARATOR = '/';

    public function __construct(
        private McpOAuthConfiguration $configuration,
        private UrlGeneratorInterface $urlGenerator,
    ) {
    }

    public function provideIssuer(): string
    {
        return rtrim($this->configuration->issuer, self::PATH_SEPARATOR);
    }

    public function provideResourcePath(): string
    {
        return rtrim($this->urlGenerator->generate($this->configuration->resourceRoute), self::PATH_SEPARATOR);
    }

    public function isResourcePath(string $resourcePath): bool
    {
        return StringHelper::isSame($this->provideResourcePath(), self::PATH_SEPARATOR . $resourcePath);
    }

    public function isResource(string $resource): bool
    {
        return StringHelper::isSame(rtrim($resource, self::PATH_SEPARATOR), $this->provideResource());
    }

    public function provideResource(): string
    {
        return $this->provideIssuer() . $this->provideResourcePath();
    }

    public function provideResourceMetadataUrl(): string
    {
        $resourcePath = ltrim($this->provideResourcePath(), self::PATH_SEPARATOR);
        if (StringHelper::isEmpty($resourcePath)) {
            return $this->provideIssuer() . $this->urlGenerator->generate(self::ROUTE_PROTECTED_RESOURCE);
        }

        return $this->provideIssuer() . $this->urlGenerator->generate(
            self::ROUTE_PROTECTED_RESOURCE_PATH,
            ['resourcePath' => $resourcePath],
        );
    }

    public function provideAuthorizationCompleteUrl(string $requestId, string $approval): string
    {
        return $this->provideIssuer() . $this->urlGenerator->generate(
            self::ROUTE_AUTHORIZE_COMPLETE,
            [
                self::QUERY_REQUEST => $requestId,
                self::QUERY_APPROVAL => $approval,
            ],
        );
    }

    public function provideConsentUrl(string $requestId): string
    {
        return str_replace(
            search: McpOAuthConfiguration::CONSENT_URL_REQUEST_ID_PLACEHOLDER,
            replace: $requestId,
            subject: $this->configuration->consentUrl,
        );
    }

    public function provideProtectedResourceMetadata(): McpOAuthProtectedResourceMetadataDto
    {
        return new McpOAuthProtectedResourceMetadataDto(
            resource: $this->provideResource(),
            authorizationServers: [$this->provideIssuer()],
            resourceName: $this->configuration->resourceName,
        );
    }

    public function provideAuthorizationServerMetadata(): McpOAuthAuthorizationServerMetadataDto
    {
        return new McpOAuthAuthorizationServerMetadataDto(
            issuer: $this->provideIssuer(),
            authorizationEndpoint: $this->provideIssuer() . $this->urlGenerator->generate(self::ROUTE_AUTHORIZE),
            tokenEndpoint: $this->provideIssuer() . $this->urlGenerator->generate(self::ROUTE_TOKEN),
            registrationEndpoint: $this->configuration->registrationEnabled
                ? $this->provideIssuer() . $this->urlGenerator->generate(self::ROUTE_REGISTER)
                : null,
        );
    }
}
