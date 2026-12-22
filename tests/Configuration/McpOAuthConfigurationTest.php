<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Configuration;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use PHPUnit\Framework\TestCase;

final class McpOAuthConfigurationTest extends TestCase
{
    private const string NON_ROTATING_CLIENT_ID = 'example-app';
    private const string ROTATING_CLIENT_ID = 'example-rotating-app';

    public function testClientOfADisabledRegistrationKeepsItsRotation(): void
    {
        $configuration = $this->createConfiguration(
            allowedClientHosts: ['client.example.com'],
            registrationEnabled: false,
            registrationClients: [
                new McpOAuthRegisteredClient(
                    clientId: self::NON_ROTATING_CLIENT_ID,
                    clientName: 'Example App',
                    redirectUriPrefix: 'https://redirect.example.com/r/app-',
                    rotateRefreshToken: false,
                ),
                new McpOAuthRegisteredClient(
                    clientId: self::ROTATING_CLIENT_ID,
                    clientName: 'Example Rotating App',
                    redirectUriPrefix: 'https://redirect.example.com/r/rotating-app-',
                ),
            ],
        );

        self::assertNull($configuration->findRegisteredClient(self::NON_ROTATING_CLIENT_ID));
        self::assertTrue($configuration->isNonRotatingClientId(self::NON_ROTATING_CLIENT_ID));
    }

    /**
     * @param list<string|null> $allowedClientHosts
     * @param list<McpOAuthRegisteredClient> $registrationClients
     */
    private function createConfiguration(
        array $allowedClientHosts,
        bool $registrationEnabled = false,
        array $registrationClients = [],
    ): McpOAuthConfiguration {
        return new McpOAuthConfiguration(
            issuer: 'https://mcp.example.com',
            resourceRoute: '_mcp_endpoint_example',
            resourceName: 'Example',
            consentUrl: 'https://admin.example.com/consent/{requestId}',
            accessTokenLifetime: 3_600,
            refreshTokenLifetime: 2_592_000,
            grantLifetime: 7_776_000,
            allowedClientHosts: $allowedClientHosts,
            registrationEnabled: $registrationEnabled,
            registrationClients: $registrationClients,
        );
    }
}
