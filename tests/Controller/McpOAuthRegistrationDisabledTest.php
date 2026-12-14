<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Tests\AnzuTestKernel;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Kernel\AnzuKernel;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthRegistrationDisabledTest extends AbstractControllerTestCase
{
    private const string AUTHORIZATION_SERVER_PATH = '/.well-known/oauth-authorization-server';

    public function testRegisterIsNotFound(): void
    {
        self::$client->request(
            method: Request::METHOD_POST,
            uri: McpOAuthTestConfiguration::REGISTER_URI,
            server: ['CONTENT_TYPE' => 'application/json'],
            content: json_encode(value: ['redirect_uris' => [McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI]], flags: JSON_THROW_ON_ERROR),
        );

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
    }

    public function testMetadataHaveNoRegistrationEndpoint(): void
    {
        $response = $this->requestJson(Request::METHOD_GET, McpOAuthTestConfiguration::ISSUER . self::AUTHORIZATION_SERVER_PATH);

        self::assertResponseIsSuccessful();
        self::assertSame(McpOAuthTestConfiguration::TOKEN_URI, $response['token_endpoint']);
        self::assertArrayNotHasKey('registration_endpoint', $response);
    }

    protected static function createKernel(array $options = []): AnzuKernel
    {
        return parent::createKernel(['environment' => AnzuTestKernel::ENVIRONMENT_OAUTH2] + $options);
    }
}
