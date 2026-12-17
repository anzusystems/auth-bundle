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
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use DateTimeImmutable;
use LogicException;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\DataProvider;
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

    #[DataProvider('refusedTokenDataProvider')]
    public function testRefusedTokenIsLogged(string $refusal, McpTokenFailureReason $expectedReason, ?int $expectedUserId): void
    {
        $token = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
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
            $personalAccessToken->setRevokedAt(new DateTimeImmutable('-1 hour'));
        }
        if (self::REFUSAL_EXPIRED === $refusal) {
            $personalAccessToken->setExpiresAt(new DateTimeImmutable('-1 year'));
        }
        if (self::REFUSAL_DISABLED_USER === $refusal) {
            $this->getUser(UserFixtures::TOKEN_MANAGER_ID)->setEnabled(false);
        }
        $this->getEntityManager()->flush();

        $response = $this->requestMcpEndpoint($plainToken);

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
                connection: is_int($expectedUserId) ? $personalAccessToken->getMcpConnection() : null,
                userId: $expectedUserId,
            )],
            $this->getSentAuthFailureRecords(),
        );
    }

    /**
     * @return iterable<string, array{string, McpTokenFailureReason, int|null}>
     */
    public static function refusedTokenDataProvider(): iterable
    {
        yield 'unknown selector' => [self::REFUSAL_UNKNOWN_SELECTOR, McpTokenFailureReason::UnknownToken, null];
        yield 'known selector with another secret' => [self::REFUSAL_OTHER_SECRET, McpTokenFailureReason::InvalidSecret, UserFixtures::TOKEN_MANAGER_ID];
        yield 'token moved to another user' => [self::REFUSAL_OTHER_USER, McpTokenFailureReason::InvalidSecret, UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID];
        yield 'revoked token' => [self::REFUSAL_REVOKED, McpTokenFailureReason::Revoked, UserFixtures::TOKEN_MANAGER_ID];
        yield 'expired token' => [self::REFUSAL_EXPIRED, McpTokenFailureReason::Expired, UserFixtures::TOKEN_MANAGER_ID];
        yield 'disabled user' => [self::REFUSAL_DISABLED_USER, McpTokenFailureReason::UserDisabled, UserFixtures::TOKEN_MANAGER_ID];
    }

    #[DataProvider('legacyTokenDataProvider')]
    public function testLegacyTokenWorks(string $legacyToken): void
    {
        $this->createLegacyToken($legacyToken);
        $this->getEntityManager()->flush();

        $response = $this->requestMcpEndpoint($legacyToken);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function legacyTokenDataProvider(): iterable
    {
        yield '64 hex characters' => [AbstractPersonalAccessToken::TOKEN_PREFIX . str_repeat('ab', 32)];
        yield 'seeded token' => [self::SEEDED_LEGACY_TOKEN];
    }

    #[DataProvider('refusedLegacyTokenDataProvider')]
    public function testRefusedLegacyTokenIsLogged(string $refusal, McpTokenFailureReason $expectedReason): void
    {
        $personalAccessToken = $this->createLegacyToken(self::SEEDED_LEGACY_TOKEN);
        if (self::REFUSAL_REVOKED === $refusal) {
            $personalAccessToken->setRevokedAt(new DateTimeImmutable('-1 hour'));
        }
        if (self::REFUSAL_EXPIRED === $refusal) {
            $personalAccessToken->setExpiresAt(new DateTimeImmutable('-1 year'));
        }
        $this->getEntityManager()->flush();

        $response = $this->requestMcpEndpoint(self::SEEDED_LEGACY_TOKEN);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        $this->assertInfoLoggedOnce(McpTokenFailure::LOG_MESSAGE, [
            'reason' => $expectedReason->value,
            'tokenKind' => McpTokenKind::PersonalAccessToken->value,
            'credentialType' => McpAuthMethod::PersonalAccessToken->value,
            'credentialId' => $personalAccessToken->getId(),
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => null,
        ]);
        self::assertSame(
            [$this->createAuthFailureRecord(reason: $expectedReason, connection: $personalAccessToken->getMcpConnection(), userId: UserFixtures::TOKEN_MANAGER_ID)],
            $this->getSentAuthFailureRecords(),
        );
    }

    /**
     * @return iterable<string, array{string, McpTokenFailureReason}>
     */
    public static function refusedLegacyTokenDataProvider(): iterable
    {
        yield 'revoked token' => [self::REFUSAL_REVOKED, McpTokenFailureReason::Revoked];
        yield 'expired token' => [self::REFUSAL_EXPIRED, McpTokenFailureReason::Expired];
    }

    public function testRevokedTokenIsLoggedWithinTheIpLimit(): void
    {
        $token = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $token->personalAccessToken->setRevokedAt(new DateTimeImmutable('-1 hour'));
        $this->getEntityManager()->flush();

        $logged = 0;
        $recorded = 0;
        for ($request = 0; $request <= McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT; ++$request) {
            self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($token->token)->getStatusCode());
            $logged += $this->countRevokedLogs();
            $recorded += count($this->getSentAuthFailureRecords());
        }

        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $logged);
        self::assertSame(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT, $recorded);
    }

    /**
     * @return array<string, mixed>
     */
    private function createAuthFailureRecord(McpTokenFailureReason $reason, ?McpConnection $connection, ?int $userId): array
    {
        return [
            ApiLog::FIELD_FAILURE_REASON => $reason->value,
            ApiLog::FIELD_TOKEN_KIND => McpTokenKind::PersonalAccessToken->value,
            ApiLog::FIELD_CREDENTIAL => null === $connection ? null : $this->createCredentialRecord($connection),
            ApiLog::FIELD_USER_ID => $userId,
        ];
    }

    private function countRevokedLogs(): int
    {
        return array_filter(
            $this->getLogHandler()->getRecords(),
            static fn (LogRecord $record): bool => Level::Info === $record->level
                && McpTokenFailure::LOG_MESSAGE === $record->message
                && McpTokenFailureReason::Revoked->value === ($record->context['reason'] ?? null),
        ) |> count(...);
    }

    private function createLegacyToken(string $legacyToken): AbstractPersonalAccessToken
    {
        $personalAccessToken = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken;
        $plainToken = $this->getTokenUtil()->createPlainTokenFromValue(McpTokenKind::PersonalAccessToken, $legacyToken)
            ?? throw new LogicException('The personal access token has no known format.');
        self::assertTrue($plainToken->isLegacy());

        return $personalAccessToken
            ->setSelector(null)
            ->setTokenHash($this->getTokenUtil()->createLegacyTokenHash($plainToken));
    }
}
