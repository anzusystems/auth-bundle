<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpConnection;

use AnzuSystems\AuthBundle\Domain\McpConnection\Checker\McpTokenFailureLogChecker;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpTokenFailure;
use AnzuSystems\CommonBundle\Log\RateLimiter\ApiLogRecordLimiter;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

final class McpTokenFailureLogCheckerTest extends TestCase
{
    private const string URI = '/mcp';
    private const string REMOTE_ADDR = 'REMOTE_ADDR';
    private const string IPV4_FIRST = '192.0.2.1';
    private const string IPV4_SECOND = '192.0.2.2';
    private const string IPV6_FIRST = '2001:db8:0:1::1';
    private const string IPV6_SAME_NETWORK = '2001:db8:0:1::2';
    private const int CONNECTION_ID = 7;
    private const int OTHER_CONNECTION_ID = 8;
    private const string CLIENT_NAME = 'Example client';
    private const int LIMIT = 1;

    #[DataProvider('sharedKeyDataProvider')]
    public function testSecondRefusalSharesTheLimit(
        McpTokenFailure $first,
        ?string $firstIp,
        McpTokenFailure $second,
        ?string $secondIp,
        bool $isShared,
    ): void {
        $checker = new McpTokenFailureLogChecker(new ApiLogRecordLimiter($this->createRateLimiterFactory()));

        self::assertTrue($checker->isAccepted(request: $this->createRequest($firstIp), failure: $first));
        self::assertSame(false === $isShared, $checker->isAccepted(request: $this->createRequest($secondIp), failure: $second));
    }

    /**
     * @return iterable<string, array{first: McpTokenFailure, firstIp: string|null, second: McpTokenFailure, secondIp: string|null, isShared: bool}>
     */
    public static function sharedKeyDataProvider(): iterable
    {
        yield 'one connection from one address' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV4_FIRST,
            'second' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'secondIp' => self::IPV4_FIRST,
            'isShared' => true,
        ];
        yield 'one connection from one IPv6 network' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV6_FIRST,
            'second' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'secondIp' => self::IPV6_SAME_NETWORK,
            'isShared' => true,
        ];
        yield 'one connection from two addresses' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV4_FIRST,
            'second' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'secondIp' => self::IPV4_SECOND,
            'isShared' => false,
        ];
        yield 'two connections from one address' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV4_FIRST,
            'second' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::OTHER_CONNECTION_ID),
            'secondIp' => self::IPV4_FIRST,
            'isShared' => false,
        ];
        yield 'one id of two credential types' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::InvalidSecret, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV4_FIRST,
            'second' => self::createConnectionFailure(
                reason: McpTokenFailureReason::InvalidSecret,
                authMethod: McpAuthMethod::PersonalAccessToken,
                connectionId: self::CONNECTION_ID,
            ),
            'secondIp' => self::IPV4_FIRST,
            'isShared' => false,
        ];
        yield 'revoked connections from one address' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::Revoked, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV4_FIRST,
            'second' => self::createConnectionFailure(reason: McpTokenFailureReason::Revoked, authMethod: McpAuthMethod::OAuth, connectionId: self::OTHER_CONNECTION_ID),
            'secondIp' => self::IPV4_FIRST,
            'isShared' => true,
        ];
        yield 'revoked connection from two addresses' => [
            'first' => self::createConnectionFailure(reason: McpTokenFailureReason::Revoked, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'firstIp' => self::IPV4_FIRST,
            'second' => self::createConnectionFailure(reason: McpTokenFailureReason::Revoked, authMethod: McpAuthMethod::OAuth, connectionId: self::CONNECTION_ID),
            'secondIp' => self::IPV4_SECOND,
            'isShared' => false,
        ];
        yield 'expired connection and unknown token from one address' => [
            'first' => self::createConnectionFailure(
                reason: McpTokenFailureReason::Expired,
                authMethod: McpAuthMethod::PersonalAccessToken,
                connectionId: self::CONNECTION_ID,
            ),
            'firstIp' => self::IPV4_FIRST,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'secondIp' => self::IPV4_FIRST,
            'isShared' => true,
        ];
        yield 'unknown and malformed token from one IPv6 network' => [
            'first' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'firstIp' => self::IPV6_FIRST,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MalformedToken, kind: null),
            'secondIp' => self::IPV6_SAME_NETWORK,
            'isShared' => true,
        ];
        yield 'unknown tokens from two IPv4 addresses' => [
            'first' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'firstIp' => self::IPV4_FIRST,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'secondIp' => self::IPV4_SECOND,
            'isShared' => false,
        ];
        yield 'missing and unknown token from one address' => [
            'first' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MissingToken, kind: null),
            'firstIp' => self::IPV4_FIRST,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'secondIp' => self::IPV4_FIRST,
            'isShared' => false,
        ];
        yield 'missing tokens from one IPv6 network' => [
            'first' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MissingToken, kind: null),
            'firstIp' => self::IPV6_FIRST,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MissingToken, kind: null),
            'secondIp' => self::IPV6_SAME_NETWORK,
            'isShared' => true,
        ];
        yield 'missing tokens from two IPv4 addresses' => [
            'first' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MissingToken, kind: null),
            'firstIp' => self::IPV4_FIRST,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::MissingToken, kind: null),
            'secondIp' => self::IPV4_SECOND,
            'isShared' => false,
        ];
        yield 'unknown tokens without a request' => [
            'first' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'firstIp' => null,
            'second' => McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken),
            'secondIp' => null,
            'isShared' => true,
        ];
    }

    public function testEveryRefusalIsAcceptedWithoutALimiter(): void
    {
        $checker = new McpTokenFailureLogChecker(new ApiLogRecordLimiter());
        $failure = McpTokenFailure::createWithoutConnection(reason: McpTokenFailureReason::UnknownToken, kind: McpTokenKind::AccessToken);

        for ($refusal = 0; $refusal <= self::LIMIT; ++$refusal) {
            self::assertTrue($checker->isAccepted(request: null, failure: $failure));
        }
    }

    private function createRateLimiterFactory(): RateLimiterFactory
    {
        return new RateLimiterFactory(
            config: [
                'id' => 'mcp_token_failure_log_test',
                'policy' => 'fixed_window',
                'limit' => self::LIMIT,
                'interval' => '1 minute',
            ],
            storage: new InMemoryStorage(),
        );
    }

    private function createRequest(?string $clientIp): ?Request
    {
        if (null === $clientIp) {
            return null;
        }

        return Request::create(uri: self::URI, server: [self::REMOTE_ADDR => $clientIp]);
    }

    private static function createConnectionFailure(McpTokenFailureReason $reason, McpAuthMethod $authMethod, int $connectionId): McpTokenFailure
    {
        return new McpTokenFailure(
            reason: $reason,
            kind: McpTokenKind::AccessToken,
            connection: new McpConnection(authMethod: $authMethod, id: $connectionId, clientId: null, clientName: self::CLIENT_NAME),
        );
    }
}
