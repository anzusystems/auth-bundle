<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpOAuth\RateLimiter;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use RuntimeException;
use Stringable;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

final class McpOAuthRateLimiterTest extends TestCase
{
    private const string URI = '/oauth/token';
    private const string REMOTE_ADDR = 'REMOTE_ADDR';
    private const string IPV4_FIRST = '192.0.2.1';
    private const string IPV4_SECOND = '192.0.2.2';
    private const string IPV6_FIRST = '2001:db8:0:1::1';
    private const string IPV6_SAME_NETWORK = '2001:db8:0:1::2';
    private const string IPV6_OTHER_NETWORK = '2001:db8:0:2::1';
    private const int LIMIT = 1;

    /**
     * @var list<string>
     */
    private array $warnings = [];

    public function testUnavailableLockLetsTheRequestThroughWithAWarning(): void
    {
        $rateLimiter = $this->createRateLimiter(lockFactory: new LockFactory(self::createUnavailableStore()));

        $rateLimiter->consume($this->createRequest(self::IPV4_FIRST));
        $rateLimiter->consume($this->createRequest(self::IPV4_FIRST));

        self::assertSame([McpOAuthRateLimiter::LOG_MESSAGE_LIMITER_UNAVAILABLE, McpOAuthRateLimiter::LOG_MESSAGE_LIMITER_UNAVAILABLE], $this->warnings);
    }

    #[DataProvider('sharedLimitDataProvider')]
    public function testSecondAddressSharesTheLimit(string $firstAddress, string $secondAddress, bool $isShared): void
    {
        $rateLimiter = $this->createRateLimiter(lockFactory: null);
        $rateLimiter->consume($this->createRequest($firstAddress));

        if ($isShared) {
            $this->expectException(McpOAuthRateLimitException::class);
        }
        $rateLimiter->consume($this->createRequest($secondAddress));

        self::assertFalse($isShared);
    }

    /**
     * @return iterable<string, array{firstAddress: string, secondAddress: string, isShared: bool}>
     */
    public static function sharedLimitDataProvider(): iterable
    {
        yield 'IPv6 addresses of one /64 network' => [
            'firstAddress' => self::IPV6_FIRST,
            'secondAddress' => self::IPV6_SAME_NETWORK,
            'isShared' => true,
        ];
        yield 'IPv6 addresses of two networks' => [
            'firstAddress' => self::IPV6_FIRST,
            'secondAddress' => self::IPV6_OTHER_NETWORK,
            'isShared' => false,
        ];
        yield 'two IPv4 addresses' => [
            'firstAddress' => self::IPV4_FIRST,
            'secondAddress' => self::IPV4_SECOND,
            'isShared' => false,
        ];
    }

    private function createRateLimiter(?LockFactory $lockFactory): McpOAuthRateLimiter
    {
        $warnings = &$this->warnings;
        $logger = new class($warnings) extends AbstractLogger {
            /**
             * @param list<string> $warnings
             */
            public function __construct(
                private array &$warnings,
            ) {
            }

            public function log($level, string|Stringable $message, array $context = []): void
            {
                $this->warnings[] = (string) $message;
            }
        };

        return new McpOAuthRateLimiter(
            rateLimiterFactory: new RateLimiterFactory(
                config: ['id' => 'mcp_oauth_test', 'policy' => 'fixed_window', 'limit' => self::LIMIT, 'interval' => '1 minute'],
                storage: new InMemoryStorage(),
                lockFactory: $lockFactory,
            ),
            logger: $logger,
        );
    }

    private function createRequest(string $clientIp): Request
    {
        return Request::create(uri: self::URI, server: [self::REMOTE_ADDR => $clientIp]);
    }

    private static function createUnavailableStore(): PersistingStoreInterface
    {
        return new class() implements PersistingStoreInterface {
            public function save(Key $key): void
            {
                throw new RuntimeException('Redis is down.');
            }

            public function delete(Key $key): void
            {
            }

            public function exists(Key $key): bool
            {
                return false;
            }

            public function putOffExpiration(Key $key, float $ttl): void
            {
            }
        };
    }
}
