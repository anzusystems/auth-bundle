<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Security;

use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\McpConnectionProvider;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\Entity\AnzuUser;
use LogicException;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Http\Authenticator\Token\PostAuthenticationToken;

final class McpConnectionProviderTest extends TestCase
{
    private const string FIREWALL_NAME = 'mcp';

    public function testRequestWithoutSecurityTokenHasNoConnection(): void
    {
        self::assertNull(new McpConnectionProvider(new TokenStorage())->provideConnection());
    }

    public function testTokenOfAnotherAuthenticatorHasNoConnection(): void
    {
        self::assertNull($this->createProvider([])->provideConnection());
    }

    public function testConnectionComesFromTheSecurityToken(): void
    {
        $connection = new McpConnection(
            authMethod: McpAuthMethod::OAuth,
            id: 42,
            clientId: 'https://client.example.com/oauth/metadata',
            clientName: 'Example Client',
        );

        self::assertSame(
            $connection,
            $this->createProvider([PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE => $connection])
                ->provideConnection(),
        );
    }

    public function testMalformedAttributeFails(): void
    {
        $provider = $this->createProvider([PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE => 42]);

        $this->expectException(LogicException::class);

        $provider->provideConnection();
    }

    /**
     * @param array<string, mixed> $tokenAttributes
     */
    private function createProvider(array $tokenAttributes): McpConnectionProvider
    {
        $token = new PostAuthenticationToken(
            user: $this->createStub(AnzuUser::class),
            firewallName: self::FIREWALL_NAME,
            roles: [],
        );
        $token->setAttributes($tokenAttributes);
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken($token);

        return new McpConnectionProvider($tokenStorage);
    }
}
