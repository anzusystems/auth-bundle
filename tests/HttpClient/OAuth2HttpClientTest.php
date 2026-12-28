<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\HttpClient;

use AnzuSystems\AuthBundle\Configuration\OAuth2Configuration;
use AnzuSystems\AuthBundle\Exception\SsoUserNotFoundException;
use AnzuSystems\AuthBundle\Exception\UnsuccessfulUserInfoRequestException;
use AnzuSystems\AuthBundle\HttpClient\OAuth2HttpClient;
use AnzuSystems\AuthBundle\Model\SsoUserDto;
use AnzuSystems\AuthBundle\Tests\AnzuTestKernel;
use AnzuSystems\AuthBundle\Util\JwtUtil;
use AnzuSystems\CommonBundle\Kernel\AnzuKernel;
use AnzuSystems\CommonBundle\Tests\AnzuKernelTestCase;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class OAuth2HttpClientTest extends AnzuKernelTestCase
{
    private const string EMAIL = 'new.user@example.com';
    private const string USER_ID = '123';

    protected function setUp(): void
    {
        parent::setUp();

        self::getContainer()->get(OAuth2Configuration::class)->getAccessTokenCachePool()->clear();
    }

    /**
     * @param class-string<UnsuccessfulUserInfoRequestException> $expectedException
     */
    #[DataProvider('failedUserInfoDataProvider')]
    public function testGetSsoUserInfoByEmailFailure(int $statusCode, string $expectedException): void
    {
        $this->mockResponses(new MockResponse('{}', ['http_code' => $statusCode]));

        try {
            self::getContainer()->get(OAuth2HttpClient::class)->getSsoUserInfoByEmail(self::EMAIL);
            self::fail('The failed request was not reported.');
        } catch (UnsuccessfulUserInfoRequestException $exception) {
            self::assertSame($expectedException, $exception::class);
        }
    }

    /**
     * @return iterable<string, array{statusCode: int, expectedException: class-string<UnsuccessfulUserInfoRequestException>}>
     */
    public static function failedUserInfoDataProvider(): iterable
    {
        yield 'unknown user' => ['statusCode' => Response::HTTP_NOT_FOUND, 'expectedException' => SsoUserNotFoundException::class];
        yield 'failing server' => ['statusCode' => Response::HTTP_INTERNAL_SERVER_ERROR, 'expectedException' => UnsuccessfulUserInfoRequestException::class];
    }

    public function testCreateSsoUser(): void
    {
        $userResponse = new MockResponse(json_encode(['id' => self::USER_ID, 'email' => self::EMAIL], JSON_THROW_ON_ERROR), ['http_code' => Response::HTTP_CREATED]);
        $serviceToken = $this->mockResponses($userResponse);

        $user = self::getContainer()->get(OAuth2HttpClient::class)->createSsoUser(self::EMAIL);

        self::assertSame(self::USER_ID, $user->getId());
        self::assertSame(self::EMAIL, $user->getEmail());
        self::assertSame(Request::METHOD_POST, $userResponse->getRequestMethod());
        self::assertSame('https://sso.example.com/user', $userResponse->getRequestUrl());
        self::assertSame('{"email":"new.user@example.com"}', $userResponse->getRequestOptions()['body']);
        self::assertContains('Authorization: Bearer ' . $serviceToken, $userResponse->getRequestOptions()['headers']);
    }

    public function testCreateSsoUserWithoutTheAddressSendsNothing(): void
    {
        $httpClient = new MockHttpClient();
        $client = new OAuth2HttpClient(
            client: $httpClient,
            configuration: new OAuth2Configuration(
                ssoAccessTokenUrl: 'https://sso.example.com/token',
                ssoAuthorizeUrl: '',
                ssoRedirectUrl: '',
                ssoUserInfoUrl: '',
                ssoUserInfoByEmailUrl: '',
                ssoUserInfoClass: SsoUserDto::class,
                ssoClientId: 'example-client',
                ssoClientSecret: '',
                ssoPublicCert: '',
                ssoScopes: [],
                ssoScopeDelimiter: ' ',
                considerAccessTokenAsJwt: true,
                accessTokenCachePool: new ArrayAdapter(),
            ),
            serializer: self::getContainer()->get(Serializer::class),
        );

        try {
            $client->createSsoUser(self::EMAIL);
            self::fail('The missing address was not reported.');
        } catch (UnsuccessfulUserInfoRequestException) {
            self::assertSame(0, $httpClient->getRequestsCount());
        }
    }

    protected static function createKernel(array $options = []): AnzuKernel
    {
        return parent::createKernel(['environment' => AnzuTestKernel::ENVIRONMENT_OAUTH2] + $options);
    }

    /**
     * @return string the service token the provider issues before the given response
     */
    private function mockResponses(MockResponse $response): string
    {
        $serviceToken = self::getContainer()->get(JwtUtil::class)->create('example-service', new DateTimeImmutable('+1 hour'))->toString();
        self::getContainer()->get(MockHttpClient::class)->setResponseFactory([
            new MockResponse(json_encode(['access_token' => $serviceToken], JSON_THROW_ON_ERROR)),
            $response,
        ]);

        return $serviceToken;
    }
}
