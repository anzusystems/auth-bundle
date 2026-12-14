<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Tests\AnzuTestKernel;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Kernel\AnzuKernel;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthRegistrationDisabledTest extends AbstractControllerTestCase
{
    use McpOAuthTestTrait;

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

    public function testNonRotatingClientKeepsItsRefreshToken(): void
    {
        $code = random_bytes(McpOAuthSecretFactory::SECRET_BYTES) |> bin2hex(...);
        self::getContainer()->get(McpOAuthCodeStore::class)->create(
            plainCode: $code,
            code: new McpOAuthCodeDto(
                clientId: McpOAuthTestConfiguration::DISABLED_REGISTRATION_CLIENT_ID,
                clientName: McpOAuthTestConfiguration::DISABLED_REGISTRATION_CLIENT_NAME,
                redirectUri: McpOAuthTestConfiguration::DISABLED_REGISTRATION_REDIRECT_URI,
                codeChallenge: McpOAuthTestConfiguration::createCodeChallenge(self::CODE_VERIFIER),
                resource: McpOAuthTestConfiguration::RESOURCE,
                userId: UserFixtures::TOKEN_MANAGER_ID,
                tools: new McpOAuthConsentDto(),
            ),
        );
        $exchangeResponse = $this->createCodeExchangeFields(
            code: $code,
            clientId: McpOAuthTestConfiguration::DISABLED_REGISTRATION_CLIENT_ID,
            redirectUri: McpOAuthTestConfiguration::DISABLED_REGISTRATION_REDIRECT_URI,
        ) |> $this->requestToken(...);
        self::assertSame(Response::HTTP_OK, $exchangeResponse->getStatusCode());
        $tokens = $this->createTokenResponse($exchangeResponse);

        $response = $this->createRefreshFields(refreshToken: $tokens->refreshToken, clientId: McpOAuthTestConfiguration::DISABLED_REGISTRATION_CLIENT_ID)
            |> $this->requestToken(...);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame($tokens->refreshToken, $this->createTokenResponse($response)->refreshToken);
    }

    protected static function createKernel(array $options = []): AnzuKernel
    {
        return parent::createKernel(['environment' => AnzuTestKernel::ENVIRONMENT_OAUTH2] + $options);
    }
}
