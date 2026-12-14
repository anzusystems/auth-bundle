<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Configuration;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class McpOAuthConfigurationTest extends TestCase
{
    private const string REGISTRATION_CLIENT_ID = 'example-app';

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
        string $registrationClientId,
        string $clientId,
        bool $expectedRegistered,
        bool $expectedNonRotating,
    ): void {
        $configuration = $this->createConfiguration(
            allowedClientHosts: ['client.example.com'],
            registrationEnabled: $registrationEnabled,
            registrationClientId: $registrationClientId,
        );

        self::assertSame($expectedRegistered, $configuration->isRegisteredClientId($clientId));
        self::assertSame($expectedNonRotating, $configuration->isNonRotatingClientId($clientId));
    }

    /**
     * @return iterable<string, array{bool, string, string, bool, bool}>
     */
    public static function registrationClientIdDataProvider(): iterable
    {
        yield 'enabled registration' => [true, self::REGISTRATION_CLIENT_ID, self::REGISTRATION_CLIENT_ID, true, true];
        yield 'disabled registration with its client_id' => [false, self::REGISTRATION_CLIENT_ID, self::REGISTRATION_CLIENT_ID, false, true];
        yield 'without a client_id' => [false, '', '', false, false];
        yield 'another client_id' => [true, self::REGISTRATION_CLIENT_ID, 'https://client.example.com/oauth/client-metadata', false, false];
    }

    /**
     * @param list<string|null> $allowedClientHosts
     */
    private function createConfiguration(
        array $allowedClientHosts,
        bool $registrationEnabled = false,
        string $registrationClientId = '',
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
            registrationClientId: $registrationClientId,
        );
    }
}
