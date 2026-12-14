<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\HttpClient;

use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthClientMetadataMockClientCallback
{
    public const string CLIENT_HOST = 'client.example.com';
    public const string WEB_CLIENT_HOST = 'web.example.com';

    public const string LOOPBACK_CLIENT_ID = self::CLIENT_URL_PREFIX . 'client-metadata';
    public const string LOOPBACK_CLIENT_NAME = 'Example Client';
    public const string LOCALHOST_REDIRECT_URI = 'http://localhost/callback';
    public const string LOOPBACK_IP_REDIRECT_URI = 'http://127.0.0.1/callback';
    public const string WEB_CLIENT_ID = 'https://' . self::WEB_CLIENT_HOST . '/oauth/client-metadata';
    public const string WEB_REDIRECT_URI = 'https://' . self::WEB_CLIENT_HOST . '/callback';
    public const string WEB_HTTP_REDIRECT_URI = 'http://' . self::WEB_CLIENT_HOST . '/callback';
    public const string WRONG_CLIENT_ID_URL = self::CLIENT_URL_PREFIX . 'wrong-client-id';
    public const string CLIENT_SECRET_URL = self::CLIENT_URL_PREFIX . 'client-secret';
    public const string PRIVATE_KEY_JWT_URL = self::CLIENT_URL_PREFIX . 'private-key-jwt';
    public const string PRIVATE_KEY_JWT_ONLY_URL = self::CLIENT_URL_PREFIX . 'private-key-jwt-only';
    public const string TOO_LARGE_URL = self::CLIENT_URL_PREFIX . 'too-large';
    public const string NOT_FOUND_URL = self::CLIENT_URL_PREFIX . 'not-found';
    public const string HTML_URL = self::CLIENT_URL_PREFIX . 'html';
    public const string REDIRECT_URL = self::CLIENT_URL_PREFIX . 'redirect';
    public const string TOO_LARGE_DECLARED_URL = self::CLIENT_URL_PREFIX . 'too-large-declared';
    public const string NON_STRING_REDIRECT_URI_URL = self::CLIENT_URL_PREFIX . 'non-string-redirect-uri';
    public const string NON_STRING_GRANT_TYPE_URL = self::CLIENT_URL_PREFIX . 'non-string-grant-type';
    public const string MIXED_CLIENT_ID = self::CLIENT_URL_PREFIX . 'mixed-redirect-uris';
    public const string CUSTOM_SCHEME_REDIRECT_URI = 'example-editor://client/callback';
    public const string LOOPBACK_IP_ROOT_REDIRECT_URI = 'http://127.0.0.1/';
    public const string LOCALHOST_WITHOUT_PATH_REDIRECT_URI = 'http://localhost';
    public const string IPV6_LOOPBACK_REDIRECT_URI = 'http://[::1]/callback';

    private const string CLIENT_URL_PREFIX = 'https://' . self::CLIENT_HOST . '/oauth/';

    private const int TOO_LARGE_BYTES = 6_144;
    private const string CONTENT_TYPE_JSON = 'application/json';
    private const string CONTENT_TYPE_HTML = 'text/html';

    /**
     * @var array<string, int>
     */
    private array $requestCounts = [];

    public function __invoke(string $method, string $url): MockResponse
    {
        $this->requestCounts[$url] = $this->countRequests($url) + 1;

        return match ($url) {
            self::LOOPBACK_CLIENT_ID => $this->createJsonResponse([
                'client_id' => self::LOOPBACK_CLIENT_ID,
                'client_name' => self::LOOPBACK_CLIENT_NAME,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI, self::LOOPBACK_IP_REDIRECT_URI],
                'grant_types' => ['authorization_code', 'refresh_token'],
                'token_endpoint_auth_method' => 'none',
            ]),
            self::WEB_CLIENT_ID => $this->createJsonResponse([
                'client_id' => self::WEB_CLIENT_ID,
                'redirect_uris' => [self::WEB_REDIRECT_URI],
            ]),
            self::WRONG_CLIENT_ID_URL => $this->createJsonResponse([
                'client_id' => self::LOOPBACK_CLIENT_ID,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI],
            ]),
            self::CLIENT_SECRET_URL => $this->createJsonResponse([
                'client_id' => self::CLIENT_SECRET_URL,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI],
                'token_endpoint_auth_method' => 'client_secret_basic',
            ]),
            self::PRIVATE_KEY_JWT_URL => $this->createJsonResponse([
                'client_id' => self::PRIVATE_KEY_JWT_URL,
                'redirect_uris' => [self::WEB_REDIRECT_URI],
                'token_endpoint_auth_method' => 'private_key_jwt',
                'token_endpoint_auth_methods_supported' => ['none', 'private_key_jwt'],
            ]),
            self::PRIVATE_KEY_JWT_ONLY_URL => $this->createJsonResponse([
                'client_id' => self::PRIVATE_KEY_JWT_ONLY_URL,
                'redirect_uris' => [self::WEB_REDIRECT_URI],
                'token_endpoint_auth_method' => 'private_key_jwt',
                'token_endpoint_auth_methods_supported' => ['private_key_jwt'],
            ]),
            self::TOO_LARGE_URL => $this->createJsonResponse([
                'client_id' => self::TOO_LARGE_URL,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI],
                'client_name' => str_repeat('x', self::TOO_LARGE_BYTES),
            ]),
            self::TOO_LARGE_DECLARED_URL => $this->createJsonResponse(
                document: [
                    'client_id' => self::TOO_LARGE_DECLARED_URL,
                    'redirect_uris' => [self::LOCALHOST_REDIRECT_URI],
                    'client_name' => str_repeat('x', self::TOO_LARGE_BYTES),
                ],
                declareLength: true,
            ),
            self::NON_STRING_REDIRECT_URI_URL => $this->createJsonResponse([
                'client_id' => self::NON_STRING_REDIRECT_URI_URL,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI, 42],
            ]),
            self::NON_STRING_GRANT_TYPE_URL => $this->createJsonResponse([
                'client_id' => self::NON_STRING_GRANT_TYPE_URL,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI],
                'grant_types' => ['authorization_code', 42],
            ]),
            self::MIXED_CLIENT_ID => $this->createJsonResponse([
                'client_id' => self::MIXED_CLIENT_ID,
                'redirect_uris' => [
                    self::CUSTOM_SCHEME_REDIRECT_URI,
                    self::LOOPBACK_IP_ROOT_REDIRECT_URI,
                    self::LOCALHOST_WITHOUT_PATH_REDIRECT_URI,
                    self::IPV6_LOOPBACK_REDIRECT_URI,
                    self::WEB_HTTP_REDIRECT_URI,
                ],
            ]),
            self::HTML_URL => new MockResponse('<html></html>', [
                'response_headers' => ['content-type' => self::CONTENT_TYPE_HTML],
            ]),
            self::REDIRECT_URL => new MockResponse('', [
                'http_code' => Response::HTTP_FOUND,
                'response_headers' => ['location' => self::LOOPBACK_CLIENT_ID],
            ]),
            default => new MockResponse('', ['http_code' => Response::HTTP_NOT_FOUND]),
        };
    }

    public function countRequests(string $url): int
    {
        return $this->requestCounts[$url] ?? 0;
    }

    /**
     * Without declareLength the body comes without content-length, as a chunked response does.
     *
     * @param array<string, mixed> $document
     */
    private function createJsonResponse(array $document, bool $declareLength = false): MockResponse
    {
        $body = json_encode($document, JSON_THROW_ON_ERROR);
        $headers = ['content-type' => self::CONTENT_TYPE_JSON];
        if ($declareLength) {
            $headers['content-length'] = (string) strlen($body);
        }

        return new MockResponse($body, ['response_headers' => $headers]);
    }
}
