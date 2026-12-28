<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenToolsUpdateDto;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;
use LogicException;
use Monolog\Level;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class PersonalAccessTokenFirewallTest extends AbstractControllerTestCase
{
    use LogAssertionsTrait;
    use McpOAuthTestTrait;

    private const string REFUSAL_UNKNOWN_SELECTOR = 'unknownSelector';
    private const string REFUSAL_OTHER_SECRET = 'otherSecret';
    private const string REFUSAL_OTHER_USER = 'otherUser';
    private const string REFUSAL_REVOKED = 'revoked';
    private const string REFUSAL_EXPIRED = 'expired';
    private const string REFUSAL_DISABLED_USER = 'disabledUser';
    private const string REFUSAL_OTHER_CHANNEL = 'otherChannel';
    private const string REFUSAL_OTHER_IP = 'otherIp';
    private const string EXT_IDENTIFIER = 'example-export';
    private const string EXT_URI = McpOAuthTestConfiguration::EXT_PATH_PREFIX . self::EXT_IDENTIFIER;
    private const array EXT_PARAMS = [
        McpOAuthTestConfiguration::EXT_PARAMETER_IDENTIFIER => self::EXT_IDENTIFIER,
    ];
    private const string SEEDED_LEGACY_TOKEN = AbstractPersonalAccessToken::TOKEN_PREFIX . 'example_sys_api_token';

    public function testTokenReachesTheMcpEndpointWithItsTools(): void
    {
        $token = $this->createToken(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            writeTools: [ExampleTool::WRITE],
            readTools: [ExampleTool::READ],
            explicitReadTools: [ExampleTool::EXPLICIT_READ],
        );

        $response = $this->requestMcpEndpoint($token->token);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame(
            [
                'userId' => UserFixtures::TOKEN_MANAGER_ID,
                'readTools' => [ExampleTool::READ],
                'writeTools' => [ExampleTool::WRITE],
                'explicitToolNames' => [ExampleTool::EXPLICIT_READ],
                'connection' => [
                    'authMethod' => McpAuthMethod::PersonalAccessToken->value,
                    'id' => $token->personalAccessToken->getId(),
                    'clientId' => null,
                    'clientName' => self::TOKEN_NAME,
                ],
            ],
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testUpdateToolsAppliesFromTheNextRequest(): void
    {
        $token = $this->createToken(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            writeTools: [ExampleTool::WRITE],
            readTools: [ExampleTool::READ],
            explicitReadTools: [ExampleTool::EXPLICIT_READ],
        );
        $this->requestMcpEndpoint($token->token);
        $dto = new PersonalAccessTokenToolsUpdateDto();
        $dto->readTools = [];
        $dto->writeTools = [];
        self::getContainer()->get(PersonalAccessTokenFacade::class)->updateTools($token->personalAccessToken, $dto);

        $response = $this->requestMcpEndpoint($token->token);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $body = json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR);
        self::assertSame([], $body['readTools']);
        self::assertSame([], $body['writeTools']);
        self::assertSame([], $body['explicitToolNames']);
    }

    /**
     * @param array<string, string>|null $expectedParams
     */
    #[DataProvider('refusedTokenDataProvider')]
    public function testRefusedTokenIsLogged(
        string $refusal,
        McpTokenFailureReason $expectedReason,
        ?int $expectedUserId,
        ApiLogChannel $tokenChannel = ApiLogChannel::Mcp,
        string $uri = self::MCP_URI,
        ?array $expectedParams = null,
    ): void {
        $token = $this->createToken(userId: UserFixtures::TOKEN_MANAGER_ID, channel: $tokenChannel);
        $personalAccessToken = $token->personalAccessToken;
        $selector = (string) $personalAccessToken->getSelector();
        $plainToken = match ($refusal) {
            self::REFUSAL_UNKNOWN_SELECTOR => sprintf('%s%s_%s', AbstractPersonalAccessToken::TOKEN_PREFIX, McpOAuthTestConfiguration::UNKNOWN_SELECTOR, substr($token->token, -64)),
            self::REFUSAL_OTHER_SECRET => sprintf('%s%s_%s', AbstractPersonalAccessToken::TOKEN_PREFIX, $selector, McpOAuthTestConfiguration::UNKNOWN_SECRET),
            default => $token->token,
        };
        if (self::REFUSAL_OTHER_USER === $refusal) {
            $personalAccessToken->setUser($this->getUser(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID));
        }
        if (self::REFUSAL_REVOKED === $refusal) {
            $personalAccessToken->setRevokedAt(new DateTimeImmutable(McpOAuthTestConfiguration::ONE_HOUR_AGO));
        }
        if (self::REFUSAL_EXPIRED === $refusal) {
            $personalAccessToken->setExpiresAt(new DateTimeImmutable('-1 year'));
        }
        if (self::REFUSAL_DISABLED_USER === $refusal) {
            $this->getUser(UserFixtures::TOKEN_MANAGER_ID)->setEnabled(false);
        }
        if (self::REFUSAL_OTHER_IP === $refusal) {
            $personalAccessToken->setAllowedIps([self::OTHER_CLIENT_IP]);
        }
        $this->getEntityManager()->flush();

        $response = $this->requestEndpoint(token: $plainToken, uri: $uri);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertIsString(json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR)['message']);
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => $expectedReason->value,
            'tokenKind' => McpTokenKind::PersonalAccessToken->value,
            'credentialType' => is_int($expectedUserId) ? McpAuthMethod::PersonalAccessToken->value : null,
            'credentialId' => is_int($expectedUserId) ? $personalAccessToken->getId() : null,
            'userId' => $expectedUserId,
            'clientId' => null,
        ]);
        $this->assertNotLogged(secret: $plainToken, expectedLevel: Level::Info);
        self::assertSame(
            [$this->createAuthFailureRecord(
                reason: $expectedReason,
                kind: McpTokenKind::PersonalAccessToken,
                connection: is_int($expectedUserId) ? $personalAccessToken->getMcpConnection() : null,
                userId: $expectedUserId,
                channel: $tokenChannel,
                params: $expectedParams,
            )],
            $this->getSentAuthFailureRecords(),
        );
        self::assertNull($this->getStoredToken((int) $personalAccessToken->getId())->getLastUsedAt());
    }

    /**
     * @return iterable<string, array{0: string, 1: McpTokenFailureReason, 2: int|null, 3?: ApiLogChannel, 4?: string, 5?: array<string, string>|null}>
     */
    public static function refusedTokenDataProvider(): iterable
    {
        yield 'unknown selector' => [self::REFUSAL_UNKNOWN_SELECTOR, McpTokenFailureReason::UnknownToken, null];
        yield 'known selector with another secret' => [self::REFUSAL_OTHER_SECRET, McpTokenFailureReason::InvalidSecret, UserFixtures::TOKEN_MANAGER_ID];
        yield 'token moved to another user' => [self::REFUSAL_OTHER_USER, McpTokenFailureReason::InvalidSecret, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID];
        yield 'revoked token' => [self::REFUSAL_REVOKED, McpTokenFailureReason::Revoked, UserFixtures::TOKEN_MANAGER_ID];
        yield 'expired token' => [self::REFUSAL_EXPIRED, McpTokenFailureReason::Expired, UserFixtures::TOKEN_MANAGER_ID];
        yield 'disabled user' => [self::REFUSAL_DISABLED_USER, McpTokenFailureReason::UserDisabled, UserFixtures::TOKEN_MANAGER_ID];
        yield 'ext token on the MCP endpoint' => [
            self::REFUSAL_OTHER_CHANNEL,
            McpTokenFailureReason::ChannelMismatch,
            UserFixtures::TOKEN_MANAGER_ID,
            ApiLogChannel::Ext,
        ];
        yield 'ext token with another secret on the MCP endpoint' => [
            self::REFUSAL_OTHER_SECRET,
            McpTokenFailureReason::InvalidSecret,
            UserFixtures::TOKEN_MANAGER_ID,
            ApiLogChannel::Ext,
        ];
        yield 'MCP token on the ext API with a long identifier' => [
            self::REFUSAL_OTHER_CHANNEL,
            McpTokenFailureReason::ChannelMismatch,
            UserFixtures::TOKEN_MANAGER_ID,
            ApiLogChannel::Mcp,
            McpOAuthTestConfiguration::EXT_PATH_PREFIX . (str_repeat('č', 256) |> rawurlencode(...)),
            [McpOAuthTestConfiguration::EXT_PARAMETER_IDENTIFIER => str_repeat('č', 255)],
        ];
        yield 'address that is not allowed' => [
            self::REFUSAL_OTHER_IP,
            McpTokenFailureReason::IpNotAllowed,
            UserFixtures::TOKEN_MANAGER_ID,
            ApiLogChannel::Ext,
            self::EXT_URI,
            self::EXT_PARAMS,
        ];
    }

    public function testReplacedExtTokenFromAnAllowedNetworkReachesTheExtApi(): void
    {
        $token = $this->createToken(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            channel: ApiLogChannel::Ext,
            allowedIps: [self::OTHER_CLIENT_IP, '127.0.0.0/8'],
        );
        $token->personalAccessToken->setReplacedAt(AnzuApp::date());
        $this->getEntityManager()->flush();

        $response = $this->requestEndpoint(token: $token->token, uri: self::EXT_URI);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
    }

    #[DataProvider('missingTokenDataProvider')]
    public function testMissingTokenIsRecordedOutsideTheMcpChannel(string $uri, bool $isRecorded): void
    {
        self::$client->request(Request::METHOD_GET, $uri);

        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        self::assertSame(
            $isRecorded
                ? [$this->createAuthFailureRecord(
                    reason: McpTokenFailureReason::MissingToken,
                    kind: null,
                    connection: null,
                    userId: null,
                    channel: ApiLogChannel::Ext,
                    params: self::EXT_PARAMS,
                )]
                : [],
            $this->getSentAuthFailureRecords(),
        );
    }

    /**
     * @return iterable<string, array{uri: string, isRecorded: bool}>
     */
    public static function missingTokenDataProvider(): iterable
    {
        yield 'ext channel' => ['uri' => self::EXT_URI, 'isRecorded' => true];
        yield 'mcp channel' => [
            'uri' => sprintf('%s/personal-access-token/user/%d', self::TOKEN_API_PREFIX, UserFixtures::TOKEN_MANAGER_ID),
            'isRecorded' => false,
        ];
    }

    public function testLegacyTokenWorks(): void
    {
        $this->createLegacyToken();
        $this->getEntityManager()->flush();

        $response = $this->requestMcpEndpoint(self::SEEDED_LEGACY_TOKEN);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
    }

    private function createLegacyToken(): void
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $plainToken = $this->getTokenUtil()->createPlainTokenFromValue(McpTokenKind::PersonalAccessToken, self::SEEDED_LEGACY_TOKEN)
            ?? throw new LogicException('The personal access token has no known format.');
        self::assertTrue($plainToken->isLegacy());

        $personalAccessToken
            ->setSelector(null)
            ->setTokenHash($this->getTokenUtil()->createLegacyTokenHash($plainToken))
        ;
    }
}
