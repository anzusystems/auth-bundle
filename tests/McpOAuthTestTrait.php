<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthTokenResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\GithubSecretScanningMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\Contracts\Security\Grant;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use LogicException;
use Redis;
use RedisException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Grants come from the real flow, so a test holds the plain access and refresh tokens of its grant.
 */
trait McpOAuthTestTrait
{
    protected const string CODE_VERIFIER = McpOAuthTestConfiguration::CODE_VERIFIER;
    protected const string LOCATION_HEADER = 'Location';
    protected const string STATE = 'example-state';
    protected const string LOOPBACK_REDIRECT_URI = 'http://localhost:43123/callback';
    protected const string AUTHORIZE_URI = McpOAuthTestConfiguration::AUTHORIZE_URI;
    protected const string TOKEN_URI = McpOAuthTestConfiguration::TOKEN_URI;
    protected const string MCP_URI = McpOAuthTestConfiguration::ISSUER . McpOAuthTestConfiguration::RESOURCE_PATH;
    protected const string APPROVE_URI_FORMAT = '/mcp-oauth-authorization-request/%s/approve';
    protected const string DENY_URI_FORMAT = '/mcp-oauth-authorization-request/%s/deny';
    protected const string UNKNOWN_REQUEST_ID = '0123456789abcdef0123456789abcdef';
    protected const string TOKEN_API_PREFIX = '/token-api';
    protected const string FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded';
    protected const string CLIENT_IP = '127.0.0.1';
    protected const string OTHER_CLIENT_IP = '192.0.2.10';
    protected const string CLIENT_IP_SERVER_PARAMETER = 'REMOTE_ADDR';

    private const string CLOSED_REDIS_HOST = '127.0.0.1';
    private const int CLOSED_REDIS_PORT = 1;

    /**
     * @param array<string, string|null> $query null leaves the parameter out
     */
    protected function startAuthorization(array $query = [], string $appendedQueryString = ''): Response
    {
        $parameters = array_filter(
            $query + $this->createAuthorizationQuery(),
            static fn (?string $value): bool => is_string($value),
        );
        self::$client->request(
            Request::METHOD_GET,
            self::AUTHORIZE_URI . '?' . http_build_query(data: $parameters, encoding_type: PHP_QUERY_RFC3986) . $appendedQueryString,
        );

        return self::$client->getResponse();
    }

    /**
     * @return array<string, string>
     */
    protected function createAuthorizationQuery(
        string $clientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
        string $redirectUri = self::LOOPBACK_REDIRECT_URI,
    ): array {
        return [
            McpOAuthParameters::RESPONSE_TYPE => McpOAuthAuthorizationServerMetadataDto::RESPONSE_TYPE_CODE,
            McpOAuthParameters::CLIENT_ID => $clientId,
            McpOAuthParameters::REDIRECT_URI => $redirectUri,
            McpOAuthParameters::CODE_CHALLENGE => McpOAuthTestConfiguration::createCodeChallenge(self::CODE_VERIFIER),
            McpOAuthParameters::CODE_CHALLENGE_METHOD => McpOAuthAuthorizationServerMetadataDto::CODE_CHALLENGE_METHOD_S256,
            McpOAuthParameters::STATE => self::STATE,
            McpOAuthParameters::RESOURCE => McpOAuthTestConfiguration::RESOURCE,
        ];
    }

    /**
     * @param array<string, string|null> $query
     */
    protected function startAuthorizationRequest(array $query = []): string
    {
        $response = $this->startAuthorization($query);
        self::assertSame(Response::HTTP_FOUND, $response->getStatusCode());

        return (string) $response->headers->get(self::LOCATION_HEADER) |> $this->extractRequestId(...);
    }

    protected function extractRequestId(string $consentUrl): string
    {
        $requestId = substr($consentUrl, strlen(McpOAuthTestConfiguration::CONSENT_URL_PREFIX));
        self::assertMatchesRegularExpression('~^' . McpOAuthSecretFactory::REQUEST_ID_REQUIREMENT . '$~', $requestId);

        return $requestId;
    }

    protected function approveRequest(string $requestId, int $userId, McpOAuthConsentDto $consent = new McpOAuthConsentDto()): string
    {
        $this->loginUser($userId);
        $response = $this->requestJson(method: Request::METHOD_POST, uri: sprintf(self::APPROVE_URI_FORMAT, $requestId), payload: [
            'readTools' => $consent->readTools,
            'explicitReadTools' => $consent->explicitReadTools,
            'writeTools' => $consent->writeTools,
        ]);
        self::assertResponseIsSuccessful();

        return (string) $response['redirectUrl'];
    }

    protected function completeAuthorization(string $redirectUrl): string
    {
        self::$client->request(Request::METHOD_GET, $redirectUrl);
        $response = self::$client->getResponse();
        self::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        parse_str((string) parse_url((string) $response->headers->get(self::LOCATION_HEADER), PHP_URL_QUERY), $query);
        $code = $query[McpOAuthParameters::CODE] ?? null;
        if (false === is_string($code)) {
            throw new LogicException('The authorization did not end with a code.');
        }

        return $code;
    }

    protected function runAuthorizationFlow(
        int $userId,
        McpOAuthConsentDto $consent = new McpOAuthConsentDto(),
        string $clientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
        string $redirectUri = self::LOOPBACK_REDIRECT_URI,
    ): McpOAuthTokenResponseDto {
        $response = $this->createAuthorizationQuery(clientId: $clientId, redirectUri: $redirectUri)
            |> $this->startAuthorizationRequest(...)
            |> (fn (string $requestId): string => $this->approveRequest(requestId: $requestId, userId: $userId, consent: $consent))
            |> $this->completeAuthorization(...)
            |> (fn (string $code): array => $this->createCodeExchangeFields(code: $code, clientId: $clientId, redirectUri: $redirectUri))
            |> $this->requestToken(...);
        self::assertSame(Response::HTTP_OK, $response->getStatusCode());

        return $this->createTokenResponse($response);
    }

    /**
     * @return array<string, string>
     */
    protected function createCodeExchangeFields(
        string $code,
        string $clientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
        string $redirectUri = self::LOOPBACK_REDIRECT_URI,
    ): array {
        return [
            McpOAuthParameters::GRANT_TYPE => McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE,
            McpOAuthParameters::CODE => $code,
            McpOAuthParameters::REDIRECT_URI => $redirectUri,
            McpOAuthParameters::CLIENT_ID => $clientId,
            McpOAuthParameters::CODE_VERIFIER => self::CODE_VERIFIER,
        ];
    }

    /**
     * @return array<string, string>
     */
    protected function createRefreshFields(
        string $refreshToken,
        string $clientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
    ): array {
        return [
            McpOAuthParameters::GRANT_TYPE => McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_REFRESH_TOKEN,
            McpOAuthParameters::REFRESH_TOKEN => $refreshToken,
            McpOAuthParameters::CLIENT_ID => $clientId,
        ];
    }

    /**
     * @param array<string, string> $fields
     */
    protected function requestToken(array $fields, string $contentType = self::FORM_CONTENT_TYPE, string $appendedContent = ''): Response
    {
        self::$client->request(
            method: Request::METHOD_POST,
            uri: self::TOKEN_URI,
            server: ['CONTENT_TYPE' => $contentType],
            content: http_build_query(data: $fields, encoding_type: PHP_QUERY_RFC3986) . $appendedContent,
        );

        return self::$client->getResponse();
    }

    protected function createTokenResponse(Response $response): McpOAuthTokenResponseDto
    {
        $body = json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR);

        return new McpOAuthTokenResponseDto(
            accessToken: $body['access_token'],
            expiresIn: $body['expires_in'],
            refreshToken: $body['refresh_token'],
        );
    }

    protected function exhaustRateLimit(): void
    {
        self::getContainer()->get(McpOAuthTestConfiguration::RATE_LIMITER_SERVICE_ID)
            ->create(self::CLIENT_IP)
            ->consume(McpOAuthTestConfiguration::RATE_LIMIT);
    }

    protected function logout(): void
    {
        self::$client->setServerParameters([]);
    }

    protected function requestMcpEndpoint(string $token): Response
    {
        return $this->requestEndpoint(token: $token, uri: self::MCP_URI);
    }

    protected function requestEndpoint(string $token, string $uri): Response
    {
        $this->sendBearerToken($token);
        self::$client->request(Request::METHOD_GET, $uri);

        return self::$client->getResponse();
    }

    protected function findGrantByRefreshToken(string $refreshToken): AbstractMcpOAuthGrant
    {
        $this->getEntityManager()->clear();
        $plainToken = $this->getTokenUtil()->createPlainTokenFromValue(McpTokenKind::RefreshToken, $refreshToken)
            ?? throw new LogicException('The refresh token has no known format.');
        $repository = self::getContainer()->get(McpOAuthGrantRepository::class);
        $grant = $plainToken->isLegacy()
            ? $repository->findOneByRefreshTokenHash($this->getTokenUtil()->createLegacyTokenHash($plainToken))
            : $repository->findOneBySelector((string) $plainToken->selector);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            return $grant;
        }

        throw new LogicException('No grant holds the refresh token.');
    }

    protected function createTokenHash(string $plainToken, McpTokenKind $kind, int $userId): string
    {
        $token = $this->getTokenUtil()->createPlainTokenFromValue($kind, $plainToken)
            ?? throw new LogicException('The token has no known format.');

        return $this->getTokenUtil()->createTokenHash($token, $userId);
    }

    protected function createLegacyTokens(int $grantId): McpOAuthTokenResponseDto
    {
        $accessToken = $this->getTokenUtil()->createLegacyToken(McpTokenKind::AccessToken);
        $refreshToken = $this->getTokenUtil()->createLegacyToken(McpTokenKind::RefreshToken);
        $this->stampGrant($grantId, [
            McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_HASH => $this->getTokenUtil()->createLegacyTokenHash($refreshToken),
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_HASH => null,
            McpOAuthTestConfiguration::GRANT_COLUMN_ACCESS_TOKEN_EXPIRES_AT => null,
        ]);
        self::getContainer()->get(McpOAuthAccessTokenStore::class)
            ->create($this->getTokenUtil()->createLegacyTokenHash($accessToken), $this->getStoredGrant($grantId));

        return new McpOAuthTokenResponseDto(
            accessToken: $accessToken->value,
            expiresIn: self::getContainer()->get(McpOAuthConfiguration::class)->accessTokenLifetime,
            refreshToken: $refreshToken->value,
        );
    }

    protected function getTokenUtil(): McpTokenUtil
    {
        return self::getContainer()->get(McpTokenUtil::class);
    }

    protected function getStoredGrant(int $grantId): AbstractMcpOAuthGrant
    {
        $this->getEntityManager()->clear();
        $grant = self::getContainer()->get(McpOAuthGrantRepository::class)->find($grantId);
        if ($grant instanceof AbstractMcpOAuthGrant) {
            return $grant;
        }

        throw new LogicException(sprintf('MCP OAuth grant "%d" is not stored.', $grantId));
    }

    /**
     * @param array<string, DateTimeImmutable|int|string|null> $columns
     */
    protected function stampGrant(int $grantId, array $columns): void
    {
        $types = array_map(
            static fn (DateTimeImmutable|int|string|null $value): string => match (true) {
                is_int($value) => Types::INTEGER,
                is_string($value) => Types::STRING,
                default => Types::DATETIME_IMMUTABLE,
            },
            $columns,
        );
        $this->getMcpOAuthConnection()->update(table: McpOAuthTestConfiguration::GRANT_TABLE, data: $columns, criteria: ['id' => $grantId], types: $types);
        $this->getEntityManager()->clear();
    }

    /**
     * @param array<string, int> $permissions
     */
    protected function replaceOwnPermissions(int $userId, array $permissions): void
    {
        $this->getUser($userId)->setPermissions($permissions);
        $this->getEntityManager()->flush();
    }

    protected function grantManagePermission(int $userId): void
    {
        if (UserFixtures::SUPER_ADMIN_ID === $userId) {
            return;
        }
        $this->replaceOwnPermissions($userId, [
            McpPermission::MCP_CONNECT => Grant::ALLOW,
            McpPermission::MCP_MANAGE_CONNECTIONS => Grant::ALLOW,
        ]);
    }

    protected function getMcpOAuthRedis(): Redis
    {
        return self::getContainer()->get(McpOAuthTestConfiguration::REDIS_SERVICE_ID);
    }

    /**
     * @param string|int|null $value null removes the field
     */
    protected function changeRedisRecord(string $key, string $field, string|int|null $value): void
    {
        $record = $this->getMcpOAuthRedis()->get($key);
        if (false === is_string($record)) {
            throw new LogicException(sprintf('The Redis record "%s" does not exist.', $key));
        }
        $data = json_decode(json: $record, associative: true, flags: JSON_THROW_ON_ERROR);
        $data[$field] = $value;
        if (null === $value) {
            unset($data[$field]);
        }
        $this->getMcpOAuthRedis()->set(key: $key, value: json_encode(value: $data, flags: JSON_THROW_ON_ERROR), options: ['xx', 'keepttl']);
    }

    /**
     * phpredis reconnects by itself after close(), so only a host that refuses the connection fails every command.
     */
    protected function connectRedisToAClosedPort(): void
    {
        try {
            $this->getMcpOAuthRedis()->connect(host: self::CLOSED_REDIS_HOST, port: self::CLOSED_REDIS_PORT);
        } catch (RedisException) {
            return;
        }

        self::fail('The Redis connection to a closed port succeeded.');
    }

    protected function sendGithubReport(string $content, string $keyIdentifier = GithubSecretScanningMockClientCallback::KEY_IDENTIFIER): Response
    {
        return $this->sendReport(uri: McpOAuthTestConfiguration::GITHUB_LEAKED_TOKENS_PATH, content: $content, headers: [
            self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_KEY_IDENTIFIER) => $keyIdentifier,
            self::createServerKey(GithubSecretScanningSignatureChecker::HEADER_SIGNATURE) => $this->getGithubCallback()->sign(content: $content, keyIdentifier: $keyIdentifier),
        ]);
    }

    /**
     * @param array<string, string> $headers
     */
    protected function sendReport(string $uri, string $content, array $headers = []): Response
    {
        self::$client->request(
            method: Request::METHOD_POST,
            uri: $uri,
            server: ['CONTENT_TYPE' => 'application/json', ...$headers],
            content: $content,
        );

        return self::$client->getResponse();
    }

    protected function getGithubCallback(): GithubSecretScanningMockClientCallback
    {
        return self::getContainer()->get(GithubSecretScanningMockClientCallback::class);
    }

    protected static function createServerKey(string $header): string
    {
        return 'HTTP_' . (str_replace(search: '-', replace: '_', subject: $header) |> strtoupper(...));
    }

    protected function getClientMetadataCallback(): McpOAuthClientMetadataMockClientCallback
    {
        return self::getContainer()->get(McpOAuthClientMetadataMockClientCallback::class);
    }

    protected function getBrowserBindingCookie(): ?string
    {
        return self::$client->getCookieJar()
            ->get(name: McpOAuthResponseFactory::BROWSER_BINDING_COOKIE, path: '/', domain: McpOAuthTestConfiguration::MCP_HOST)?->getValue();
    }

    private function getMcpOAuthConnection(): Connection
    {
        return self::getContainer()->get('doctrine.dbal.default_connection');
    }
}
