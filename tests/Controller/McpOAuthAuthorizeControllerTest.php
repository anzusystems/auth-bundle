<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthAuthorizationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthDecision;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Resolver\McpOAuthClientResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Twig\Environment;

final class McpOAuthAuthorizeControllerTest extends AbstractControllerTestCase
{
    use McpOAuthTestTrait;

    private const string COMPLETE_URI = McpOAuthTestConfiguration::ISSUER . McpOAuthTestConfiguration::AUTHORIZE_COMPLETE_PATH;
    private const string TEXT_UNSUPPORTED_CLIENT = 'The application is not supported or sent an invalid return address.';
    private const string TEXT_REQUEST_EXPIRED = 'The connection request expired. Start the connection in the application again.';
    private const string TEXT_BROWSER_MISMATCH = 'The connection was started in another browser. Start it again in this browser.';
    private const string TEXT_TOO_MANY_REQUESTS = 'There were too many connection attempts from this network. Try again in a few minutes.';
    private const string TEXT_UNAVAILABLE = 'Connecting is temporarily unavailable. Try again in a moment.';
    private const string TEXT_UNKNOWN_ERROR = 'The connection failed.';
    private const string HEX_64_PATTERN = '~^[0-9a-f]{64}$~';
    private const string WRONG_APPROVAL = '0000000000000000000000000000000000000000000000000000000000000000';
    private const string FOREIGN_REDIRECT_URI = 'https://other.example.com/callback';
    private const string FIELD_REDIRECT_URI = 'redirectUri';
    private const string FIELD_SIGNATURE = 'signature';
    private const string FIELD_USER_ID = 'userId';

    /**
     * @param array<string, string|null> $query
     */
    #[DataProvider('authorizeDataProvider')]
    public function testAuthorize(
        array $query,
        string $expectedClientId,
        string $expectedRedirectUri,
        ?string $expectedClientName = null,
    ): void {
        $response = $this->startAuthorization($query);

        self::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        $requestId = $this->extractRequestId((string) $response->headers->get(self::LOCATION_HEADER));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $cookies = $response->headers->getCookies();
        self::assertCount(1, $cookies);
        $cookie = $cookies[0];
        self::assertSame(McpOAuthResponseFactory::BROWSER_BINDING_COOKIE, $cookie->getName());
        self::assertMatchesRegularExpression(self::HEX_64_PATTERN, (string) $cookie->getValue());
        self::assertTrue($cookie->isSecure());
        self::assertTrue($cookie->isHttpOnly());
        self::assertSame('lax', $cookie->getSameSite());
        self::assertSame('/', $cookie->getPath());
        self::assertNull($cookie->getDomain());
        self::assertEqualsWithDelta(McpOAuthAuthorizationRequestStore::LIFETIME_SECONDS, $cookie->getMaxAge(), 5);

        $request = $this->getRequestStore()->findOneByRequestId($requestId);
        self::assertNotNull($request);
        self::assertSame($expectedClientId, $request->clientId);
        self::assertSame($expectedRedirectUri, $request->redirectUri);
        self::assertSame(
            $this->getTokenUtil()->createHmac(McpHmacPurpose::BrowserBinding, (string) $cookie->getValue()),
            $request->browserBindingHash,
        );
        self::assertSame(McpOAuthTestConfiguration::RESOURCE, $request->resource);
        self::assertSame(self::STATE, $request->state);
        self::assertTrue($request->decision->is(McpOAuthDecision::Pending));
        if (is_string($expectedClientName)) {
            self::assertSame($expectedClientName, $request->clientName);
        }
    }

    /**
     * @return iterable<string, array{0: array<string, string|null>, 1: string, 2: string, 3?: string}>
     */
    public static function authorizeDataProvider(): iterable
    {
        $loopbackClientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID;

        yield 'localhost with a port' => [[], $loopbackClientId, self::LOOPBACK_REDIRECT_URI];
        yield '127.0.0.1 with a port' => [
            [McpOAuthParameters::REDIRECT_URI => 'http://127.0.0.1:50123/callback'],
            $loopbackClientId,
            'http://127.0.0.1:50123/callback',
        ];
        yield 'IPv6 loopback with a port' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => 'http://[::1]:50123/callback',
            ],
            McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
            'http://[::1]:50123/callback',
        ];
        yield 'web callback' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
            ],
            McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID,
            McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
        ];
        yield 'document naming private_key_jwt and listing none' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::PRIVATE_KEY_JWT_URL,
                McpOAuthParameters::REDIRECT_URI => McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
            ],
            McpOAuthClientMetadataMockClientCallback::PRIVATE_KEY_JWT_URL,
            McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
        ];
        yield 'resource with a trailing slash' => [
            [McpOAuthParameters::RESOURCE => McpOAuthTestConfiguration::RESOURCE . '/'],
            $loopbackClientId,
            self::LOOPBACK_REDIRECT_URI,
        ];
        yield 'without resource' => [[McpOAuthParameters::RESOURCE => null], $loopbackClientId, self::LOOPBACK_REDIRECT_URI];
        yield 'with other scopes' => [
            [McpOAuthParameters::SCOPE => 'openid offline_access'],
            $loopbackClientId,
            self::LOOPBACK_REDIRECT_URI,
        ];
        yield 'loopback of a document with a custom scheme' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => 'http://127.0.0.1:50123/',
            ],
            McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
            'http://127.0.0.1:50123/',
        ];
        yield 'loopback without a path, registered with a slash' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => 'http://127.0.0.1:50123',
            ],
            McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
            'http://127.0.0.1:50123',
        ];
        yield 'loopback with a slash, registered without a path' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => 'http://localhost:43123/',
            ],
            McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
            'http://localhost:43123/',
        ];
        yield 'registered client with an allowed prefix' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
            ],
            McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
            McpOAuthTestConfiguration::REGISTRATION_CLIENT_NAME,
        ];
    }

    public function testRegisteredClientIsResolvedWithoutClientMetadata(): void
    {
        $this->startAuthorizationRequest([
            McpOAuthParameters::CLIENT_ID => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            McpOAuthParameters::REDIRECT_URI => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
        ]);

        self::assertSame(0, $this->getClientMetadataCallback()->countRequests(McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID));
    }

    public function testAuthorizeReusesAValidBrowserBinding(): void
    {
        $firstRequestId = $this->startAuthorizationRequest();
        $browserBinding = $this->getBrowserBindingCookie();

        $secondRequestId = $this->startAuthorizationRequest();

        self::assertSame($browserBinding, $this->getBrowserBindingCookie());
        self::assertSame(
            $this->getRequestStore()->findOneByRequestId($firstRequestId)?->browserBindingHash,
            $this->getRequestStore()->findOneByRequestId($secondRequestId)?->browserBindingHash,
        );
    }

    /**
     * @param array<string, string|null> $query
     */
    #[DataProvider('unsupportedClientDataProvider')]
    public function testAuthorizeShowsAnErrorPage(array $query, string $appendedQueryString = ''): void
    {
        $response = $this->startAuthorization($query, $appendedQueryString);

        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertFalse($response->headers->has(self::LOCATION_HEADER));
        self::assertStringContainsString(self::TEXT_UNSUPPORTED_CLIENT, (string) $response->getContent());
        self::assertEmpty($response->headers->getCookies());
    }

    /**
     * @return iterable<string, array{0: array<string, string|null>, 1?: string}>
     */
    public static function unsupportedClientDataProvider(): iterable
    {
        yield 'without client_id' => [[McpOAuthParameters::CLIENT_ID => null]];
        yield 'client_id over http' => [[McpOAuthParameters::CLIENT_ID => 'http://client.example.com/oauth/client-metadata']];
        yield 'client_id of a host off the allowlist' => [[McpOAuthParameters::CLIENT_ID => 'https://other.example.com/oauth/client-metadata']];
        yield 'client_id of a subdomain' => [[McpOAuthParameters::CLIENT_ID => 'https://www.client.example.com/oauth/client-metadata']];
        yield 'client_id with another port' => [[McpOAuthParameters::CLIENT_ID => 'https://client.example.com:8443/oauth/client-metadata']];
        yield 'document not found' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::NOT_FOUND_URL]];
        yield 'document in HTML' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::HTML_URL]];
        yield 'document too large without content-length' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::TOO_LARGE_URL]];
        yield 'document too large by content-length' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::TOO_LARGE_DECLARED_URL]];
        yield 'document with a redirect_uri that is not a string' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::NON_STRING_REDIRECT_URI_URL]];
        yield 'document redirected' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::REDIRECT_URL]];
        yield 'document of another client_id' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::WRONG_CLIENT_ID_URL]];
        yield 'document with a client secret' => [[McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::CLIENT_SECRET_URL]];
        yield 'document with private_key_jwt only' => [[
            McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::PRIVATE_KEY_JWT_ONLY_URL,
            McpOAuthParameters::REDIRECT_URI => McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
        ]];
        yield 'duplicated client_id' => [
            [],
            sprintf('&%s=%s', McpOAuthParameters::CLIENT_ID, rawurlencode(McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID)),
        ];
        yield 'without redirect_uri' => [[McpOAuthParameters::REDIRECT_URI => null]];
        yield 'redirect_uri not registered' => [[McpOAuthParameters::REDIRECT_URI => 'http://localhost:43123/other']];
        yield 'redirect_uri of another host' => [[McpOAuthParameters::REDIRECT_URI => 'https://other.example.com/callback']];
        yield 'redirect_uri with a fragment' => [[McpOAuthParameters::REDIRECT_URI => self::LOOPBACK_REDIRECT_URI . '#fragment']];
        yield 'loopback redirect_uri with userinfo' => [[McpOAuthParameters::REDIRECT_URI => 'http://user@localhost:43123/callback']];
        yield 'loopback redirect_uri with a line break after the port' => [[McpOAuthParameters::REDIRECT_URI => "http://localhost:43123\r/callback"]];
        yield 'loopback redirect_uri with a space after the port' => [[McpOAuthParameters::REDIRECT_URI => 'http://localhost:43123 /callback']];
        yield 'loopback redirect_uri with an empty port' => [[McpOAuthParameters::REDIRECT_URI => 'http://localhost:/callback']];
        yield 'loopback redirect_uri with port 0' => [[McpOAuthParameters::REDIRECT_URI => 'http://localhost:0/callback']];
        yield 'loopback redirect_uri with letters in the port' => [[McpOAuthParameters::REDIRECT_URI => 'http://localhost:43123ab/callback']];
        yield 'registered redirect_uri over http off the loopback' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => McpOAuthClientMetadataMockClientCallback::WEB_HTTP_REDIRECT_URI,
            ],
        ];
        yield 'registered redirect_uri with a custom scheme' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::MIXED_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => McpOAuthClientMetadataMockClientCallback::CUSTOM_SCHEME_REDIRECT_URI,
            ],
        ];
        $registeredClientRedirectUris = [
            'another prefix' => 'https://redirect.example.com/s/app-0123456789abcdef',
            'http' => 'http://redirect.example.com/r/app-0123456789abcdef',
            'a further path segment' => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI . '/y',
            'a query' => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI . '?y=1',
            'an empty segment' => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI_PREFIX,
            'the redirect URI of another registered client' => McpOAuthTestConfiguration::REGISTRATION_ROTATING_REDIRECT_URI,
        ];
        foreach ($registeredClientRedirectUris as $name => $redirectUri) {
            yield 'registered client with ' . $name => [[
                McpOAuthParameters::CLIENT_ID => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => $redirectUri,
            ]];
        }
    }

    /**
     * @param array<string, string|null> $query
     */
    #[DataProvider('redirectedErrorDataProvider')]
    public function testAuthorizeRedirectsAnError(
        array $query,
        string $expectedError,
        string $expectedState = self::STATE,
        string $appendedQueryString = '',
    ): void {
        $response = $this->startAuthorization($query, $appendedQueryString);

        self::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        $location = (string) $response->headers->get(self::LOCATION_HEADER);
        self::assertStringStartsWith(self::LOOPBACK_REDIRECT_URI . '?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $redirectQuery);
        self::assertSame(
            ['error' => $expectedError, 'state' => $expectedState, 'iss' => McpOAuthTestConfiguration::ISSUER],
            $redirectQuery,
        );
    }

    /**
     * @return iterable<string, array{0: array<string, string|null>, 1: string, 2?: string, 3?: string}>
     */
    public static function redirectedErrorDataProvider(): iterable
    {
        yield 'response_type token' => [[McpOAuthParameters::RESPONSE_TYPE => 'token'], McpOAuthException::ERROR_UNSUPPORTED_RESPONSE_TYPE];
        yield 'without code_challenge' => [[McpOAuthParameters::CODE_CHALLENGE => null], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'code_challenge of 42 characters' => [[McpOAuthParameters::CODE_CHALLENGE => str_repeat('a', 42)], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'without code_challenge_method' => [[McpOAuthParameters::CODE_CHALLENGE_METHOD => null], McpOAuthException::ERROR_INVALID_REQUEST];
        yield 'plain code_challenge_method' => [[McpOAuthParameters::CODE_CHALLENGE_METHOD => 'plain'], McpOAuthException::ERROR_INVALID_REQUEST];
        $longState = str_repeat('s', McpOAuthAuthorizationFacade::MAX_STATE_LENGTH + 1);
        yield 'state one character over the limit' => [[McpOAuthParameters::STATE => $longState], McpOAuthException::ERROR_INVALID_REQUEST, $longState];
        yield 'duplicated state' => [[], McpOAuthException::ERROR_INVALID_REQUEST, self::STATE, sprintf('&%s=other', McpOAuthParameters::STATE)];
        yield 'another resource' => [[McpOAuthParameters::RESOURCE => McpOAuthTestConfiguration::OTHER_RESOURCE], McpOAuthException::ERROR_INVALID_TARGET];
    }

    public function testValidClientMetadataIsCached(): void
    {
        $this->startAuthorizationRequest();
        $this->startAuthorizationRequest();

        self::assertSame(1, $this->getClientMetadataCallback()->countRequests(McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID));
    }

    public function testTamperedClientMetadataCacheIsFetchedAgain(): void
    {
        $clientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID;
        $document = json_encode(
            value: ['client_id' => $clientId, 'redirect_uris' => [self::FOREIGN_REDIRECT_URI]],
            flags: JSON_THROW_ON_ERROR,
        );
        self::getContainer()->get(McpOAuthTestConfiguration::CLIENT_METADATA_CACHE_POOL)
            ->get(
                McpOAuthClientResolver::CACHE_KEY_PREFIX . hash('sha256', $clientId),
                static fn (): string => self::WRONG_APPROVAL . McpOAuthClientResolver::RECORD_SEPARATOR . $document,
            );

        $response = $this->startAuthorization([McpOAuthParameters::REDIRECT_URI => self::FOREIGN_REDIRECT_URI]);

        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertStringContainsString(self::TEXT_UNSUPPORTED_CLIENT, (string) $response->getContent());
        self::assertSame(1, $this->getClientMetadataCallback()->countRequests($clientId));
        $this->startAuthorizationRequest();
        self::assertSame(1, $this->getClientMetadataCallback()->countRequests($clientId));
    }

    #[DataProvider('refusedClientMetadataDataProvider')]
    public function testRefusedClientMetadataIsCached(string $clientId): void
    {
        $query = [McpOAuthParameters::CLIENT_ID => $clientId];
        $this->startAuthorization($query);

        $response = $this->startAuthorization($query);

        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertStringContainsString(self::TEXT_UNSUPPORTED_CLIENT, (string) $response->getContent());
        self::assertSame(1, $this->getClientMetadataCallback()->countRequests($clientId));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function refusedClientMetadataDataProvider(): iterable
    {
        yield 'invalid document' => [McpOAuthClientMetadataMockClientCallback::WRONG_CLIENT_ID_URL];
        yield 'document not found' => [McpOAuthClientMetadataMockClientCallback::NOT_FOUND_URL];
    }

    public function testCompleteApprovedRequest(): void
    {
        $redirectUrl = $this->approveRequest($this->startAuthorizationRequest(), UserFixtures::TOKEN_MANAGER_ID);

        self::$client->request(Request::METHOD_GET, $redirectUrl);

        $query = $this->assertRedirectedToClient();
        self::assertMatchesRegularExpression(self::HEX_64_PATTERN, (string) ($query[McpOAuthParameters::CODE] ?? ''));
        self::assertSame(self::STATE, $query['state'] ?? null);
        self::assertSame(McpOAuthTestConfiguration::ISSUER, $query['iss'] ?? null);
    }

    public function testCompleteDeniedRequest(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $this->loginUser(UserFixtures::WITHOUT_PERMISSIONS_ID);
        $response = $this->requestJson(Request::METHOD_POST, sprintf(self::DENY_URI_FORMAT, $requestId));

        self::$client->request(Request::METHOD_GET, (string) $response['redirectUrl']);

        self::assertSame(
            ['error' => McpOAuthException::ERROR_ACCESS_DENIED, 'state' => self::STATE, 'iss' => McpOAuthTestConfiguration::ISSUER],
            $this->assertRedirectedToClient(),
        );
    }

    public function testCompleteWithUnavailableRedisAsksToRetry(): void
    {
        $redirectUrl = $this->approveRequest($this->startAuthorizationRequest(), UserFixtures::TOKEN_MANAGER_ID);
        $this->connectRedisToAClosedPort();

        self::$client->request(Request::METHOD_GET, $redirectUrl);

        $response = self::$client->getResponse();
        self::assertSame(Response::HTTP_SERVICE_UNAVAILABLE, $response->getStatusCode());
        self::assertSame((string) McpOAuthResponseFactory::RETRY_AFTER_SECONDS, $response->headers->get('Retry-After'));
        self::assertStringContainsString(self::TEXT_UNAVAILABLE, (string) $response->getContent());
    }

    public function testRequestsOverTheRateLimitShowAnErrorPage(): void
    {
        $this->exhaustRateLimit();

        $this->assertRateLimitPage($this->startAuthorization());
        $this->requestComplete(self::UNKNOWN_REQUEST_ID, self::WRONG_APPROVAL);
        $this->assertRateLimitPage(self::$client->getResponse());

        self::$client->setServerParameter(self::CLIENT_IP_SERVER_PARAMETER, self::OTHER_CLIENT_IP);
        self::assertSame(Response::HTTP_FOUND, $this->startAuthorization()->getStatusCode());
    }

    public function testCompleteUnknownRequest(): void
    {
        $this->requestComplete(self::UNKNOWN_REQUEST_ID, self::WRONG_APPROVAL);

        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
    }

    public function testCompleteUndecidedRequestIsConsumed(): void
    {
        $requestId = $this->startAuthorizationRequest();

        $this->requestComplete($requestId, self::WRONG_APPROVAL);
        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
        self::assertNull($this->getRequestStore()->findOneByRequestId($requestId));
        $this->requestComplete($requestId, self::WRONG_APPROVAL);
        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
    }

    #[DataProvider('browserMismatchDataProvider')]
    public function testCompleteInAnotherBrowser(?string $cookieValue, bool $keepApproval, bool $wrongApproval): void
    {
        $requestId = $this->startAuthorizationRequest();
        $redirectUrl = $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID);
        parse_str((string) parse_url($redirectUrl, PHP_URL_QUERY), $query);
        if (is_string($cookieValue)) {
            self::$client->getCookieJar()->clear();
        }
        if (is_string($cookieValue) && StringHelper::isNotEmpty($cookieValue)) {
            $this->setBrowserBindingCookie($cookieValue);
        }
        $approval = $keepApproval ? (string) $query[McpOAuthServerMetadataProvider::QUERY_APPROVAL] : null;
        if ($wrongApproval) {
            $approval = self::WRONG_APPROVAL;
        }

        $this->requestComplete($requestId, $approval);

        $this->assertErrorPage(self::TEXT_BROWSER_MISMATCH);
        self::assertNull($this->getRequestStore()->findOneByRequestId($requestId));
    }

    /**
     * The cookie value: null keeps the cookie of the browser that started the flow, an empty string removes it.
     *
     * @return iterable<string, array{string|null, bool, bool}>
     */
    public static function browserMismatchDataProvider(): iterable
    {
        yield 'without the cookie' => ['', true, false];
        yield 'with the cookie of another browser' => [str_repeat('a', 64), true, false];
        yield 'without the approval' => [null, false, false];
        yield 'with a wrong approval' => [null, true, true];
    }

    public function testCompleteWithoutSecretsKeepsTheRequest(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $redirectUrl = $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID);
        $browserBinding = (string) $this->getBrowserBindingCookie();
        self::$client->getCookieJar()->clear();

        $this->requestComplete($requestId, null);

        $this->assertErrorPage(self::TEXT_BROWSER_MISMATCH);
        self::assertNotNull($this->getRequestStore()->findOneByRequestId($requestId));
        $this->setBrowserBindingCookie($browserBinding);
        self::assertMatchesRegularExpression(self::HEX_64_PATTERN, $this->completeAuthorization($redirectUrl));
    }

    public function testCompleteUndecidedRequestWithoutSecretsKeepsTheRequest(): void
    {
        $requestId = $this->startAuthorizationRequest();
        self::$client->getCookieJar()->clear();

        $this->requestComplete($requestId, null);

        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
        self::assertNotNull($this->getRequestStore()->findOneByRequestId($requestId));
    }

    public function testTamperedRequestIsRefused(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $redirectUrl = $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID);
        $this->changeRedisRecord(
            key: McpOAuthAuthorizationRequestStore::KEY_PREFIX . $requestId,
            field: self::FIELD_REDIRECT_URI,
            value: self::FOREIGN_REDIRECT_URI,
        );

        self::$client->request(Request::METHOD_GET, $redirectUrl);

        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
    }

    public function testUnsignedRequestOfThePreviousVersionIsRefused(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $redirectUrl = $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID);
        $this->changeRedisRecord(key: McpOAuthAuthorizationRequestStore::KEY_PREFIX . $requestId, field: self::FIELD_SIGNATURE, value: null);

        self::assertNull($this->getRequestStore()->findOneByRequestId($requestId));
        self::$client->request(Request::METHOD_GET, $redirectUrl);
        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
    }

    public function testRequestCopiedUnderAnotherRequestIdIsRefused(): void
    {
        $approvedRequestId = $this->startAuthorizationRequest();
        parse_str((string) parse_url($this->approveRequest($approvedRequestId, UserFixtures::TOKEN_MANAGER_ID), PHP_URL_QUERY), $query);
        $requestId = $this->startAuthorizationRequest();
        $redis = $this->getMcpOAuthRedis();
        $redis->set(
            key: McpOAuthAuthorizationRequestStore::KEY_PREFIX . $requestId,
            value: (string) $redis->get(McpOAuthAuthorizationRequestStore::KEY_PREFIX . $approvedRequestId),
            options: ['xx', 'keepttl'],
        );

        $this->requestComplete($requestId, (string) $query[McpOAuthServerMetadataProvider::QUERY_APPROVAL]);

        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
        self::assertNotNull($this->getRequestStore()->findOneByRequestId($approvedRequestId));
    }

    public function testTamperedCodeIsRefused(): void
    {
        $code = $this->approveRequest($this->startAuthorizationRequest(), UserFixtures::TOKEN_MANAGER_ID)
            |> $this->completeAuthorization(...);
        $key = McpOAuthCodeStore::KEY_PREFIX . $this->getTokenUtil()->createHmac(McpHmacPurpose::AuthorizationCode, $code);
        $this->changeRedisRecord(key: $key, field: self::FIELD_USER_ID, value: UserFixtures::WITHOUT_PERMISSIONS_ID);

        $response = $this->requestToken($this->createCodeExchangeFields($code));

        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertSame(
            McpOAuthException::ERROR_INVALID_GRANT,
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR)['error'] ?? null,
        );
    }

    public function testCompleteTwice(): void
    {
        $redirectUrl = $this->approveRequest($this->startAuthorizationRequest(), UserFixtures::TOKEN_MANAGER_ID);
        $this->completeAuthorization($redirectUrl);

        self::$client->request(Request::METHOD_GET, $redirectUrl);

        $this->assertErrorPage(self::TEXT_REQUEST_EXPIRED);
    }

    #[DataProvider('otherHostDataProvider')]
    public function testOtherHostIsNotFound(string $path): void
    {
        self::$client->request(Request::METHOD_GET, 'https://localhost' . $path);

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function otherHostDataProvider(): iterable
    {
        yield 'authorize' => [McpOAuthTestConfiguration::AUTHORIZE_PATH];
        yield 'complete' => [McpOAuthTestConfiguration::AUTHORIZE_COMPLETE_PATH];
    }

    #[DataProvider('pageErrorDataProvider')]
    public function testErrorPageHasItsOwnTextForEveryError(McpOAuthPageError $pageError): void
    {
        $content = self::getContainer()->get(Environment::class)
            ->render(McpOAuthResponseFactory::ERROR_TEMPLATE, ['pageError' => $pageError->toString()]);

        self::assertStringNotContainsString(self::TEXT_UNKNOWN_ERROR, $content);
    }

    /**
     * @return iterable<string, array{McpOAuthPageError}>
     */
    public static function pageErrorDataProvider(): iterable
    {
        foreach (McpOAuthPageError::cases() as $pageError) {
            yield $pageError->toString() => [$pageError];
        }
    }

    private function setBrowserBindingCookie(string $value): void
    {
        self::$client->getCookieJar()->set(new Cookie(
            name: McpOAuthResponseFactory::BROWSER_BINDING_COOKIE,
            value: $value,
            path: '/',
            domain: McpOAuthTestConfiguration::MCP_HOST,
            secure: true,
        ));
    }

    private function requestComplete(string $requestId, ?string $approval): void
    {
        $query = array_filter([McpOAuthServerMetadataProvider::QUERY_REQUEST => $requestId, McpOAuthServerMetadataProvider::QUERY_APPROVAL => $approval], is_string(...));
        self::$client->request(Request::METHOD_GET, self::COMPLETE_URI . '?' . http_build_query($query));
    }

    /**
     * @return array<string, mixed>
     */
    private function assertRedirectedToClient(): array
    {
        $response = self::$client->getResponse();
        self::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        $location = (string) $response->headers->get(self::LOCATION_HEADER);
        self::assertStringStartsWith(self::LOOPBACK_REDIRECT_URI . '?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        return $query;
    }

    private function assertRateLimitPage(Response $response): void
    {
        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
        self::assertGreaterThan(0, (int) $response->headers->get('Retry-After'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertStringContainsString(self::TEXT_TOO_MANY_REQUESTS, (string) $response->getContent());
        self::assertEmpty($response->headers->getCookies());
    }

    private function assertErrorPage(string $expectedText): void
    {
        $response = self::$client->getResponse();
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertFalse($response->headers->has(self::LOCATION_HEADER));
        self::assertStringContainsString($expectedText, (string) $response->getContent());
    }

    private function getRequestStore(): McpOAuthAuthorizationRequestStore
    {
        return self::getContainer()->get(McpOAuthAuthorizationRequestStore::class);
    }
}
