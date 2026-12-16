<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Configuration;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class McpOAuthConfigurationTest extends TestCase
{
    private const string NON_ROTATING_CLIENT_ID = 'example-app';
    private const string ROTATING_CLIENT_ID = 'example-rotating-app';

    /**
     * @param list<string|null> $allowedClientHosts
     */
    #[DataProvider('emptyOrInvalidAllowedClientHostsDataProvider')]
    public function testEmptyOrInvalidAllowedClientHostsAreRefused(array $allowedClientHosts): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"anzu_systems_auth.mcp_oauth.client_metadata.allowed_hosts"');

        $this->createConfiguration($allowedClientHosts);
    }

    /**
     * @return iterable<string, array{list<string|null>}>
     */
    public static function emptyOrInvalidAllowedClientHostsDataProvider(): iterable
    {
        yield 'empty variable' => [[]];
        yield 'blank host' => [[' ']];
        yield 'host next to an empty YAML entry' => [['client.example.com', null]];
        yield 'url instead of a host' => [['https://client.example.com']];
        yield 'host with a path' => [['client.example.com/oauth']];
    }

    /**
     * @param list<string> $allowedClientHosts
     */
    #[DataProvider('allowedClientHostsDataProvider')]
    public function testAllowedClientHostsAreAccepted(array $allowedClientHosts): void
    {
        self::assertSame($allowedClientHosts, $this->createConfiguration($allowedClientHosts)->allowedClientHosts);
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function allowedClientHostsDataProvider(): iterable
    {
        yield 'host next to an empty entry of a trailing comma' => [['client.example.com', '']];
        yield 'host with spaces and capital letters' => [[' Client.Example.com ']];
    }

    #[DataProvider('registrationClientIdDataProvider')]
    public function testRegistrationClientId(
        bool $registrationEnabled,
        string $clientId,
        ?string $expectedRegisteredClientId,
        bool $expectedNonRotating,
    ): void {
        $configuration = $this->createConfiguration(
            allowedClientHosts: ['client.example.com'],
            registrationEnabled: $registrationEnabled,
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

        self::assertSame($expectedRegisteredClientId, $configuration->findRegisteredClient($clientId)?->clientId);
        self::assertSame($expectedNonRotating, $configuration->isNonRotatingClientId($clientId));
    }

    /**
     * @return iterable<string, array{bool, string, string|null, bool}>
     */
    public static function registrationClientIdDataProvider(): iterable
    {
        yield 'enabled registration, non-rotating client' => [true, self::NON_ROTATING_CLIENT_ID, self::NON_ROTATING_CLIENT_ID, true];
        yield 'enabled registration, rotating client' => [true, self::ROTATING_CLIENT_ID, self::ROTATING_CLIENT_ID, false];
        yield 'disabled registration, non-rotating client' => [false, self::NON_ROTATING_CLIENT_ID, null, true];
        yield 'disabled registration, rotating client' => [false, self::ROTATING_CLIENT_ID, null, false];
        yield 'another client_id' => [true, 'https://client.example.com/oauth/client-metadata', null, false];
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
