<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Configuration;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class McpOAuthConfigurationTest extends TestCase
{
    /**
     * @param list<string|null> $allowedClientHosts
     */
    #[DataProvider('emptyAllowedClientHostsDataProvider')]
    public function testEmptyAllowedClientHostsFromTheEnvironmentAreRefused(array $allowedClientHosts): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"anzu_systems_auth.mcp_oauth.client_metadata.allowed_hosts"');

        new McpOAuthConfiguration(
            issuer: 'https://mcp.example.com',
            resourceRoute: '_mcp_endpoint_example',
            resourceName: 'Example',
            consentUrl: 'https://admin.example.com/consent/{requestId}',
            accessTokenLifetime: 3_600,
            refreshTokenLifetime: 2_592_000,
            grantLifetime: 7_776_000,
            allowedClientHosts: $allowedClientHosts,
        );
    }

    /**
     * @return iterable<string, array{list<string|null>}>
     */
    public static function emptyAllowedClientHostsDataProvider(): iterable
    {
        yield 'empty variable' => [[]];
        yield 'blank host' => [[' ']];
        yield 'host next to an empty YAML entry' => [['client.example.com', null]];
    }
}
