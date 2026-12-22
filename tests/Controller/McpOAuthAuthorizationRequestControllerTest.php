<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Controller;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRequestDecidedException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthDecision;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationRequestDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\Contracts\Security\Grant;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class McpOAuthAuthorizationRequestControllerTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string URI_FORMAT = '/mcp-oauth-authorization-request/%s';
    private const string TOKEN_KIND_PERSONAL = 'personal';
    private const string TOKEN_KIND_OAUTH = 'oauth';
    private const string APPROVAL_PATTERN_FORMAT = '~^%s\?%s=%s&%s=([0-9a-f]{64})$~';

    /**
     * @param array<string, string|null> $query
     */
    #[DataProvider('getOneDataProvider')]
    public function testGetOne(
        array $query,
        string $expectedClientName,
        string $expectedRedirectUriHost,
        bool $expectedLoopback,
        ?string $expectedClientHost = null,
    ): void {
        $requestId = $this->startAuthorizationRequest($query);
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(Request::METHOD_GET, sprintf(self::URI_FORMAT, $requestId));

        self::assertResponseIsSuccessful();
        $clientId = $query[McpOAuthParameters::CLIENT_ID] ?? McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID;
        self::assertSame($requestId, $response['requestId']);
        self::assertSame($clientId, $response['clientId']);
        self::assertSame($expectedClientName, $response['clientName']);
        self::assertSame($expectedClientHost ?? parse_url((string) $clientId, PHP_URL_HOST), $response['clientHost']);
        self::assertSame($expectedRedirectUriHost, $response['redirectUriHost']);
        self::assertSame($expectedLoopback, $response['redirectUriLoopback']);
        self::assertIsString($response['expiresAt']);
    }

    /**
     * @return iterable<string, array{0: array<string, string|null>, 1: string, 2: string, 3: bool, 4?: string}>
     */
    public static function getOneDataProvider(): iterable
    {
        yield 'application on this computer' => [[], McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME, 'localhost', true];
        yield 'web application without a name' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI,
            ],
            McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_HOST,
            McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_HOST,
            false,
        ];
        $registrationRedirectUriHost = (string) parse_url(McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI, PHP_URL_HOST);
        yield 'registered client' => [
            [
                McpOAuthParameters::CLIENT_ID => McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
                McpOAuthParameters::REDIRECT_URI => McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
            ],
            McpOAuthTestConfiguration::REGISTRATION_CLIENT_NAME,
            $registrationRedirectUriHost,
            false,
            $registrationRedirectUriHost,
        ];
    }

    #[DataProvider('getOneRefusedDataProvider')]
    public function testGetOneRefused(?int $userId, bool $unknownRequest, int $expectedStatusCode): void
    {
        $requestId = $unknownRequest ? self::UNKNOWN_REQUEST_ID : $this->startAuthorizationRequest();
        if (is_int($userId)) {
            $this->loginUser($userId);
        }

        $this->requestJson(Request::METHOD_GET, sprintf(self::URI_FORMAT, $requestId));

        self::assertResponseStatusCodeSame($expectedStatusCode);
    }

    /**
     * @return iterable<string, array{int|null, bool, int}>
     */
    public static function getOneRefusedDataProvider(): iterable
    {
        yield 'unknown request' => [UserFixtures::TOKEN_MANAGER_ID, true, Response::HTTP_NOT_FOUND];
        yield 'without permissions' => [UserFixtures::WITHOUT_PERMISSIONS_ID, false, Response::HTTP_FORBIDDEN];
    }

    public function testApprove(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $consent = $this->createConsent(readTools: [ExampleTool::READ], explicitReadTools: [ExampleTool::EXPLICIT_READ], writeTools: [ExampleTool::WRITE]);

        $redirectUrl = $this->approveRequest(requestId: $requestId, userId: UserFixtures::TOKEN_MANAGER_ID, consent: $consent);

        $approval = $this->extractApproval($requestId, $redirectUrl);
        $request = $this->findRequest($requestId);
        self::assertTrue($request->decision->is(McpOAuthDecision::Approved));
        self::assertSame(UserFixtures::TOKEN_MANAGER_ID, $request->userId);
        self::assertSame($this->getTokenUtil()->createHmac(McpHmacPurpose::Approval, $approval), $request->approvalHash);
        self::assertSame([ExampleTool::READ], $request->tools->readTools);
        self::assertSame([ExampleTool::EXPLICIT_READ], $request->tools->explicitReadTools);
        self::assertSame([ExampleTool::WRITE], $request->tools->writeTools);
        $this->assertNoAuditLogSent();
    }

    /**
     * @param array<string, int>|null $permissions
     * @param list<string> $writeTools
     */
    #[DataProvider('approvePermissionDataProvider')]
    public function testApprovePermissions(int $userId, ?array $permissions, array $writeTools, int $expectedStatusCode): void
    {
        $requestId = $this->startAuthorizationRequest();
        if (is_array($permissions)) {
            $this->replaceOwnPermissions($userId, $permissions);
        }
        $this->loginUser($userId);

        $this->requestJson(
            method: Request::METHOD_POST,
            uri: sprintf(self::APPROVE_URI_FORMAT, $requestId),
            payload: ['readTools' => null, 'explicitReadTools' => [], 'writeTools' => $writeTools],
        );

        self::assertResponseStatusCodeSame($expectedStatusCode);
        $expectedDecision = Response::HTTP_OK === $expectedStatusCode ? McpOAuthDecision::Approved : McpOAuthDecision::Pending;
        self::assertTrue($this->findRequest($requestId)->decision->is($expectedDecision));
    }

    /**
     * @return iterable<string, array{int, array<string, int>|null, list<string>, int}>
     */
    public static function approvePermissionDataProvider(): iterable
    {
        $toolPermissions = [ExampleTool::READ => Grant::ALLOW, ExampleTool::EXPLICIT_READ => Grant::ALLOW];

        yield 'owner only' => [
            UserFixtures::TOKEN_MANAGER_ID,
            [McpPermission::MCP_CONNECT => Grant::ALLOW_OWNER] + $toolPermissions,
            [],
            Response::HTTP_OK,
        ];
        yield 'denied' => [
            UserFixtures::TOKEN_MANAGER_ID,
            [McpPermission::MCP_CONNECT => Grant::DENY] + $toolPermissions,
            [],
            Response::HTTP_FORBIDDEN,
        ];
        yield 'write tool without connectWithWriteTools' => [
            UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
            null,
            [ExampleTool::WRITE],
            Response::HTTP_FORBIDDEN,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, list<string>> $expectedValidationErrors
     */
    #[DataProvider('approveValidationDataProvider')]
    public function testApproveValidation(array $payload, array $expectedValidationErrors): void
    {
        $requestId = $this->startAuthorizationRequest();
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $response = $this->requestJson(method: Request::METHOD_POST, uri: sprintf(self::APPROVE_URI_FORMAT, $requestId), payload: $payload);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        $this->assertValidationErrors($response, $expectedValidationErrors);
        self::assertTrue($this->findRequest($requestId)->decision->is(McpOAuthDecision::Pending));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, list<string>>}>
     */
    public static function approveValidationDataProvider(): iterable
    {
        $invalid = [ValidationException::ERROR_FIELD_INVALID];

        yield 'read tool among the write tools' => [['writeTools' => [ExampleTool::READ]], ['writeTools' => $invalid]];
        yield 'read tool the user has no permission for' => [['readTools' => [ExampleTool::RESTRICTED_READ]], ['readTools' => $invalid]];
    }

    public function testApproveTwiceIsAConflict(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $this->approveRequest($requestId, UserFixtures::TOKEN_MANAGER_ID);
        $approvalHash = $this->findRequest($requestId)->approvalHash;

        $response = $this->requestJson(method: Request::METHOD_POST, uri: sprintf(self::APPROVE_URI_FORMAT, $requestId), payload: []);

        self::assertResponseStatusCodeSame(Response::HTTP_CONFLICT);
        self::assertSame(McpOAuthRequestDecidedException::ERROR_MESSAGE, $response['error']);
        self::assertSame($approvalHash, $this->findRequest($requestId)->approvalHash);
    }

    public function testApproveWhileAnotherDecisionIsInFlightIsAConflict(): void
    {
        $requestId = $this->startAuthorizationRequest();
        self::assertTrue($this->getRequestStore()->claimDecision($requestId));
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(method: Request::METHOD_POST, uri: sprintf(self::APPROVE_URI_FORMAT, $requestId), payload: []);

        self::assertResponseStatusCodeSame(Response::HTTP_CONFLICT);
        $request = $this->findRequest($requestId);
        self::assertTrue($request->decision->is(McpOAuthDecision::Pending));
        self::assertNull($request->approvalHash);
    }

    public function testDenyWithoutPermissions(): void
    {
        $requestId = $this->startAuthorizationRequest();
        $this->loginUser(UserFixtures::WITHOUT_PERMISSIONS_ID);

        $response = $this->requestJson(Request::METHOD_POST, sprintf(self::DENY_URI_FORMAT, $requestId));

        self::assertResponseIsSuccessful();
        $approval = $this->extractApproval($requestId, (string) $response['redirectUrl']);
        $request = $this->findRequest($requestId);
        self::assertTrue($request->decision->is(McpOAuthDecision::Denied));
        self::assertSame($this->getTokenUtil()->createHmac(McpHmacPurpose::Approval, $approval), $request->approvalHash);
        self::assertNull($request->userId);
        $this->assertNoAuditLogSent();
    }

    public function testDenyUnknownRequest(): void
    {
        $this->loginUser(UserFixtures::TOKEN_MANAGER_ID);

        $this->requestJson(Request::METHOD_POST, sprintf(self::DENY_URI_FORMAT, self::UNKNOWN_REQUEST_ID));

        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
    }

    #[DataProvider('tokenRequestDataProvider')]
    public function testRequestAuthenticatedByATokenIsForbidden(string $tokenKind): void
    {
        $token = $this->createTokenOfKind($tokenKind, UserFixtures::SUPER_ADMIN_ID);
        $requestId = $this->startAuthorizationRequest();
        $this->sendBearerToken($token);

        $this->requestJson(method: Request::METHOD_POST, uri: self::TOKEN_API_PREFIX . sprintf(self::APPROVE_URI_FORMAT, $requestId), payload: []);

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        self::assertTrue($this->findRequest($requestId)->decision->is(McpOAuthDecision::Pending));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tokenRequestDataProvider(): iterable
    {
        yield 'personal token of a super admin' => [self::TOKEN_KIND_PERSONAL];
        yield 'oauth token of a super admin' => [self::TOKEN_KIND_OAUTH];
    }

    /**
     * @param list<string>|null $readTools
     * @param list<string> $explicitReadTools
     * @param list<string> $writeTools
     */
    private function createConsent(?array $readTools = null, array $explicitReadTools = [], array $writeTools = []): McpOAuthConsentDto
    {
        $consent = new McpOAuthConsentDto();
        $consent->readTools = $readTools;
        $consent->explicitReadTools = $explicitReadTools;
        $consent->writeTools = $writeTools;

        return $consent;
    }

    private function createTokenOfKind(string $tokenKind, int $userId): string
    {
        if (self::TOKEN_KIND_PERSONAL === $tokenKind) {
            return $this->createToken($userId)->token;
        }

        return $this->runAuthorizationFlow($userId)->accessToken;
    }

    private function extractApproval(string $requestId, string $redirectUrl): string
    {
        self::assertMatchesRegularExpression(
            sprintf(
                self::APPROVAL_PATTERN_FORMAT,
                preg_quote(McpOAuthTestConfiguration::ISSUER . McpOAuthTestConfiguration::AUTHORIZE_COMPLETE_PATH, '~'),
                McpOAuthServerMetadataProvider::QUERY_REQUEST,
                $requestId,
                McpOAuthServerMetadataProvider::QUERY_APPROVAL,
            ),
            $redirectUrl,
        );
        parse_str((string) parse_url($redirectUrl, PHP_URL_QUERY), $query);

        return (string) $query[McpOAuthServerMetadataProvider::QUERY_APPROVAL];
    }

    private function findRequest(string $requestId): McpOAuthAuthorizationRequestDto
    {
        return $this->getRequestStore()->findOneByRequestId($requestId)
            ?? throw new LogicException(sprintf('The authorization request "%s" is not stored.', $requestId));
    }

    private function getRequestStore(): McpOAuthAuthorizationRequestStore
    {
        return self::getContainer()->get(McpOAuthAuthorizationRequestStore::class);
    }
}
