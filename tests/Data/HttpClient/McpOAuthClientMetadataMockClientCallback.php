<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\HttpClient;

use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthClientMetadataMockClientCallback
{
    public const array ALLOWED_HOSTS = ['client.example.com', 'web.example.com'];

    public const string LOOPBACK_CLIENT_ID = 'https://client.example.com/oauth/client-metadata';
    public const string LOOPBACK_CLIENT_NAME = 'Example Client';
    public const string LOCALHOST_REDIRECT_URI = 'http://localhost/callback';
    public const string LOOPBACK_IP_REDIRECT_URI = 'http://127.0.0.1/callback';
    public const string WEB_CLIENT_ID = 'https://web.example.com/oauth/client-metadata';
    public const string WEB_CLIENT_HOST = 'web.example.com';
    public const string WEB_REDIRECT_URI = 'https://web.example.com/callback';
    public const string WRONG_CLIENT_ID_URL = 'https://client.example.com/oauth/wrong-client-id';
    public const string CLIENT_SECRET_URL = 'https://client.example.com/oauth/client-secret';
    public const string TOO_LARGE_URL = 'https://client.example.com/oauth/too-large';
    public const string NOT_FOUND_URL = 'https://client.example.com/oauth/not-found';
    public const string HTML_URL = 'https://client.example.com/oauth/html';
    public const string REDIRECT_URL = 'https://client.example.com/oauth/redirect';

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
            self::TOO_LARGE_URL => $this->createJsonResponse([
                'client_id' => self::TOO_LARGE_URL,
                'redirect_uris' => [self::LOCALHOST_REDIRECT_URI],
                'client_name' => str_repeat('x', self::TOO_LARGE_BYTES),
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
     * @param array<string, mixed> $document
     */
    private function createJsonResponse(array $document): MockResponse
    {
        return new MockResponse(json_encode($document, JSON_THROW_ON_ERROR), [
            'response_headers' => ['content-type' => self::CONTENT_TYPE_JSON],
        ]);
    }
}
