<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthMetadataControllerTest extends AbstractControllerTestCase
{
    private const string PROTECTED_RESOURCE_PATH = '/.well-known/oauth-protected-resource';
    private const string AUTHORIZATION_SERVER_PATH = '/.well-known/oauth-authorization-server';
    private const string OTHER_HOST = 'localhost';

    #[DataProvider('protectedResourcePathDataProvider')]
    public function testProtectedResource(string $path): void
    {
        $response = $this->requestJson(Request::METHOD_GET, McpOAuthTestConfiguration::ISSUER . $path);

        self::assertResponseIsSuccessful();
        $this->assertPublicMetadataResponse();
        self::assertSame(
            [
                'resource' => McpOAuthTestConfiguration::RESOURCE,
                'authorization_servers' => [McpOAuthTestConfiguration::ISSUER],
                'resource_name' => McpOAuthTestConfiguration::RESOURCE_NAME,
                'scopes_supported' => [AbstractMcpOAuthGrant::SCOPE],
                'bearer_methods_supported' => ['header'],
            ],
            $response,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function protectedResourcePathDataProvider(): iterable
    {
        yield 'without the resource path' => [self::PROTECTED_RESOURCE_PATH];
        yield 'with the resource path' => [self::PROTECTED_RESOURCE_PATH . McpOAuthTestConfiguration::RESOURCE_PATH];
    }

    public function testAuthorizationServer(): void
    {
        $response = $this->requestJson(Request::METHOD_GET, McpOAuthTestConfiguration::ISSUER . self::AUTHORIZATION_SERVER_PATH);

        self::assertResponseIsSuccessful();
        $this->assertPublicMetadataResponse();
        self::assertSame(
            [
                'issuer' => McpOAuthTestConfiguration::ISSUER,
                'authorization_endpoint' => McpOAuthTestConfiguration::AUTHORIZE_URI,
                'token_endpoint' => McpOAuthTestConfiguration::TOKEN_URI,
                'response_types_supported' => ['code'],
                'grant_types_supported' => ['authorization_code', 'refresh_token'],
                'code_challenge_methods_supported' => ['S256'],
                'token_endpoint_auth_methods_supported' => ['none'],
                'scopes_supported' => [AbstractMcpOAuthGrant::SCOPE],
                'client_id_metadata_document_supported' => true,
                'authorization_response_iss_parameter_supported' => true,
                'registration_endpoint' => McpOAuthTestConfiguration::REGISTER_URI,
            ],
            $response,
        );
    }

    #[DataProvider('notFoundDataProvider')]
    public function testNotFound(string $host, string $path): void
    {
        self::$client->request(Request::METHOD_GET, sprintf('https://%s%s', $host, $path));

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function notFoundDataProvider(): iterable
    {
        yield 'resource metadata on another host' => [self::OTHER_HOST, self::PROTECTED_RESOURCE_PATH];
        yield 'resource metadata with the path on another host' => [
            self::OTHER_HOST,
            self::PROTECTED_RESOURCE_PATH . McpOAuthTestConfiguration::RESOURCE_PATH,
        ];
        yield 'authorization server metadata on another host' => [self::OTHER_HOST, self::AUTHORIZATION_SERVER_PATH];
        yield 'resource metadata of another path' => [McpOAuthTestConfiguration::MCP_HOST, self::PROTECTED_RESOURCE_PATH . McpOAuthTestConfiguration::OTHER_RESOURCE_PATH];
    }

    private function assertPublicMetadataResponse(): void
    {
        $response = self::$client->getResponse();
        self::assertStringContainsString('public', (string) $response->headers->get('Cache-Control'));
        self::assertSame(McpOAuthResponseFactory::METADATA_MAX_AGE_SECONDS, $response->getMaxAge());
    }
}
