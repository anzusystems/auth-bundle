<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthClientRegistrationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use LogicException;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthRegistrationControllerTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string CONTENT_TYPE_JSON = 'application/json';
    private const string REDIRECT_URI = McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI;
    private const string PREFIX = McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI_PREFIX;
    private const string OTHER_REDIRECT_URI = self::PREFIX . 'fedcba9876543210';
    private const string SANDBOX_REDIRECT_URI = 'https://redirect-sandbox.example.com/r/app-0123456789abcdef';
    private const string OTHER_PATH_REDIRECT_URI = 'https://redirect.example.com/a/app-0123456789abcdef';
    private const string ROTATING_CLIENT_REDIRECT_URI = McpOAuthTestConfiguration::REGISTRATION_ROTATING_REDIRECT_URI;
    private const array EMPTY_LOG_CONTEXT = [
        'redirect_uris' => null,
        'grant_types' => null,
        'response_types' => null,
        'token_endpoint_auth_method' => null,
        'client_name' => null,
    ];
    private const string LOG_FIELD_ERROR = 'error';
    private const int MAX_SEGMENT_LENGTH = 128;
    private const int LOGGED_VALUE_MAX_LENGTH = 512;
    private const int LOGGED_LIST_MAX_ITEMS = 10;

    /**
     * @param array<string, mixed> $document
     * @param array<string, mixed> $expectedResponse
     */
    #[DataProvider('registerDataProvider')]
    public function testRegister(array $document, array $expectedResponse, string $contentType = self::CONTENT_TYPE_JSON): void
    {
        $response = $this->register(content: json_encode(value: $document, flags: JSON_THROW_ON_ERROR), contentType: $contentType);

        self::assertSame(Response::HTTP_CREATED, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame(
            $expectedResponse,
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR),
        );
        $this->assertInfoLoggedOnce(
            McpOAuthClientRegistrationFacade::LOG_MESSAGE_REGISTERED,
            [...self::EMPTY_LOG_CONTEXT, ...array_intersect_key($document, self::EMPTY_LOG_CONTEXT)],
        );
        $this->assertNoAuditLogSent();
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2?: string}>
     */
    public static function registerDataProvider(): iterable
    {
        $defaultResponse = [
            'client_id' => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            'client_name' => McpOAuthTestConfiguration::REGISTRATION_CLIENT_NAME,
            'redirect_uris' => [self::REDIRECT_URI],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => 'none',
        ];

        yield 'only redirect_uris' => [['redirect_uris' => [self::REDIRECT_URI]], $defaultResponse];
        yield 'content type with a charset' => [
            ['redirect_uris' => [self::REDIRECT_URI]],
            $defaultResponse,
            self::CONTENT_TYPE_JSON . '; charset=utf-8',
        ];
        yield 'document of a client with its own name and private_key_jwt' => [
            [
                'redirect_uris' => [self::REDIRECT_URI, self::OTHER_REDIRECT_URI],
                'grant_types' => ['authorization_code'],
                'response_types' => ['code'],
                'token_endpoint_auth_method' => 'private_key_jwt',
                'client_name' => 'Another Name',
            ],
            [
                ...$defaultResponse,
                'redirect_uris' => [self::REDIRECT_URI, self::OTHER_REDIRECT_URI],
                'grant_types' => ['authorization_code'],
            ],
        ];
        $longestRedirectUri = self::PREFIX . substr(string: str_repeat('aZ0_-', 26), offset: 0, length: self::MAX_SEGMENT_LENGTH);
        yield 'segment of 128 characters' => [
            ['redirect_uris' => [$longestRedirectUri]],
            [...$defaultResponse, 'redirect_uris' => [$longestRedirectUri]],
        ];
        yield 'allowed redirect URI among refused ones' => [
            ['redirect_uris' => [self::SANDBOX_REDIRECT_URI, self::REDIRECT_URI, self::OTHER_PATH_REDIRECT_URI]],
            $defaultResponse,
        ];
        yield 'redirect URI of another client' => [
            ['redirect_uris' => [self::ROTATING_CLIENT_REDIRECT_URI]],
            [
                ...$defaultResponse,
                'client_id' => McpOAuthTestConfiguration::REGISTRATION_ROTATING_CLIENT_ID,
                'client_name' => McpOAuthTestConfiguration::REGISTRATION_ROTATING_CLIENT_NAME,
                'redirect_uris' => [self::ROTATING_CLIENT_REDIRECT_URI],
            ],
        ];
    }

    /**
     * @param array<string, mixed> $document
     */
    #[DataProvider('invalidRedirectUriDataProvider')]
    public function testInvalidRedirectUri(array $document): void
    {
        $response = $this->register(json_encode(value: $document, flags: JSON_THROW_ON_ERROR));

        $this->assertRegistrationError(response: $response, expectedError: McpOAuthException::ERROR_INVALID_REDIRECT_URI);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidRedirectUriDataProvider(): iterable
    {
        yield 'without redirect_uris' => [['client_name' => 'Example']];
        yield 'empty list' => [['redirect_uris' => []]];
        yield 'string instead of a list' => [['redirect_uris' => self::REDIRECT_URI]];
        yield 'number in the list' => [['redirect_uris' => [1]]];
        yield 'only refused ones' => [['redirect_uris' => [self::SANDBOX_REDIRECT_URI, self::OTHER_PATH_REDIRECT_URI]]];
        yield 'redirect URIs of two clients' => [['redirect_uris' => [self::REDIRECT_URI, self::ROTATING_CLIENT_REDIRECT_URI]]];
        $refusedRedirectUris = [
            'address off the allowed prefix' => 'https://client.example.com/callback',
            'fragment' => self::REDIRECT_URI . '#fragment',
            'userinfo' => 'https://user@redirect.example.com/r/app-0123456789abcdef',
            'http' => 'http://redirect.example.com/r/app-0123456789abcdef',
            'host that only starts like the allowed one' => 'https://redirect.example.com.evil.example.org/r/app-x',
            'empty segment' => self::PREFIX,
            'further path segment' => self::PREFIX . 'x/y',
            'dot segments' => self::PREFIX . 'x/../z',
            'encoded slash' => self::PREFIX . 'x%2Fy',
            'query' => self::PREFIX . 'x?y=1',
            'backslash' => self::PREFIX . 'x\y',
            'segment of 129 characters' => self::PREFIX . str_repeat('a', self::MAX_SEGMENT_LENGTH + 1),
        ];
        foreach ($refusedRedirectUris as $name => $redirectUri) {
            yield $name => [['redirect_uris' => [$redirectUri]]];
        }
    }

    /**
     * @param array<string, mixed> $expectedLogContext
     */
    #[DataProvider('invalidClientMetadataDataProvider')]
    public function testInvalidClientMetadata(string $content, string $contentType = self::CONTENT_TYPE_JSON, array $expectedLogContext = []): void
    {
        $response = $this->register(content: $content, contentType: $contentType);

        $this->assertRegistrationError(response: $response, expectedError: McpOAuthException::ERROR_INVALID_CLIENT_METADATA);
        $logContext = $this->findRefusedLogContext();
        foreach ($expectedLogContext as $field => $expectedValue) {
            self::assertSame($expectedValue, $logContext[$field] ?? null);
        }
    }

    /**
     * @return iterable<string, array{0: string, 1?: string, 2?: array<string, mixed>}>
     */
    public static function invalidClientMetadataDataProvider(): iterable
    {
        $validDocument = json_encode(value: ['redirect_uris' => [self::REDIRECT_URI]], flags: JSON_THROW_ON_ERROR);
        $emptyNameDocumentLength = json_encode(value: ['redirect_uris' => [self::REDIRECT_URI], 'client_name' => ''], flags: JSON_THROW_ON_ERROR)
            |> strlen(...);
        $tooLargeDocument = json_encode(
            value: [
                'redirect_uris' => [self::REDIRECT_URI],
                'client_name' => str_repeat('x', McpOAuthClientMetadataDto::MAX_DOCUMENT_BYTES + 1 - $emptyNameDocumentLength),
            ],
            flags: JSON_THROW_ON_ERROR,
        );

        yield 'text/plain' => [$validDocument, 'text/plain'];
        yield 'body one byte over the limit' => [$tooLargeDocument];
        yield 'not JSON' => ['{"redirect_uris": ['];
        yield 'JSON list instead of an object' => [sprintf('[%s]', $validDocument)];
        yield 'grant_types without authorization_code' => [
            json_encode(value: ['redirect_uris' => [self::REDIRECT_URI], 'grant_types' => ['refresh_token']], flags: JSON_THROW_ON_ERROR),
            self::CONTENT_TYPE_JSON,
            ['grant_types' => ['refresh_token']],
        ];
        yield 'response_types without code' => [
            json_encode(value: ['redirect_uris' => [self::REDIRECT_URI], 'response_types' => ['token']], flags: JSON_THROW_ON_ERROR),
            self::CONTENT_TYPE_JSON,
            ['response_types' => ['token']],
        ];
        yield 'client_name as an object' => [
            json_encode(value: ['redirect_uris' => [self::REDIRECT_URI], 'client_name' => ['first' => 'Example']], flags: JSON_THROW_ON_ERROR),
            self::CONTENT_TYPE_JSON,
            ['client_name' => 'array'],
        ];
    }

    public function testBodyOfTheLimitIsAccepted(): void
    {
        $emptyNameDocumentLength = json_encode(value: ['redirect_uris' => [self::REDIRECT_URI], 'client_name' => ''], flags: JSON_THROW_ON_ERROR)
            |> strlen(...);
        $document = json_encode(
            value: [
                'redirect_uris' => [self::REDIRECT_URI],
                'client_name' => str_repeat('x', McpOAuthClientMetadataDto::MAX_DOCUMENT_BYTES - $emptyNameDocumentLength),
            ],
            flags: JSON_THROW_ON_ERROR,
        );

        self::assertSame(McpOAuthClientMetadataDto::MAX_DOCUMENT_BYTES, strlen($document));
        self::assertSame(Response::HTTP_CREATED, $this->register($document)->getStatusCode());
    }

    public function testLoggedValuesAreShortened(): void
    {
        $redirectUris = array_map(
            static fn (int $index): string => self::PREFIX . 'app' . $index,
            range(1, self::LOGGED_LIST_MAX_ITEMS + 2),
        );
        $clientName = str_repeat('n', 600);

        $response = $this->register(json_encode(value: ['redirect_uris' => $redirectUris, 'client_name' => $clientName], flags: JSON_THROW_ON_ERROR));

        self::assertSame(Response::HTTP_CREATED, $response->getStatusCode());
        $this->assertInfoLoggedOnce(McpOAuthClientRegistrationFacade::LOG_MESSAGE_REGISTERED, [
            ...self::EMPTY_LOG_CONTEXT,
            'redirect_uris' => array_slice(array: $redirectUris, offset: 0, length: self::LOGGED_LIST_MAX_ITEMS),
            'client_name' => str_repeat('n', self::LOGGED_VALUE_MAX_LENGTH),
        ]);
    }

    public function testRequestOverTheRateLimitIsRefused(): void
    {
        $this->exhaustRateLimit();

        $response = $this->register(json_encode(value: ['redirect_uris' => [self::REDIRECT_URI]], flags: JSON_THROW_ON_ERROR));

        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
        self::assertGreaterThan(0, (int) $response->headers->get('Retry-After'));
    }

    public function testOtherHostIsNotFound(): void
    {
        $this->register(
            content: json_encode(value: ['redirect_uris' => [self::REDIRECT_URI]], flags: JSON_THROW_ON_ERROR),
            uri: 'https://localhost' . McpOAuthTestConfiguration::REGISTER_PATH,
        );

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
    }

    private function register(
        string $content,
        string $contentType = self::CONTENT_TYPE_JSON,
        string $uri = McpOAuthTestConfiguration::REGISTER_URI,
    ): Response {
        self::$client->request(method: Request::METHOD_POST, uri: $uri, server: ['CONTENT_TYPE' => $contentType], content: $content);

        return self::$client->getResponse();
    }

    private function assertRegistrationError(Response $response, string $expectedError): void
    {
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $body = json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR);
        self::assertSame($expectedError, $body['error']);
        self::assertIsString($body['error_description']);
        self::assertSame($expectedError, $this->findRefusedLogContext()[self::LOG_FIELD_ERROR] ?? null);
    }

    /**
     * @return array<string, mixed>
     */
    private function findRefusedLogContext(): array
    {
        $records = array_filter(
            $this->getLogHandler()->getRecords(),
            static fn (LogRecord $record): bool => Level::Info === $record->level
                && McpOAuthClientRegistrationFacade::LOG_MESSAGE_REFUSED === $record->message,
        );
        if (1 !== count($records)) {
            throw new LogicException(sprintf('Expected one refused registration log, found %d.', count($records)));
        }

        return array_first($records)->context;
    }
}
