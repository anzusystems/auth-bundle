<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpOAuth\RateLimiter;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

final class McpOAuthRateLimiterTest extends TestCase
{
    private const string URI = McpOAuthTestConfiguration::TOKEN_PATH;
    private const string REMOTE_ADDR = 'REMOTE_ADDR';
    private const string IPV4_FIRST = '192.0.2.1';
    private const string IPV4_SECOND = '192.0.2.2';
    private const string IPV6_FIRST = '2001:db8:0:1::1';
    private const string IPV6_SAME_NETWORK = '2001:db8:0:1::2';
    private const string IPV6_OTHER_NETWORK = '2001:db8:0:2::1';
    private const int LIMIT = 1;

    private TestHandler $logHandler;

    #[DataProvider('unavailableLockDataProvider')]
    public function testUnavailableLockLetsTheRequestThroughWithAWarning(bool $isAcquireFailing): void
    {
        $rateLimiter = $this->createRateLimiter(lockFactory: new LockFactory($this->createUnavailableStore($isAcquireFailing)));

        $rateLimiter->consume($this->createRequest(self::IPV4_FIRST));
        $rateLimiter->consume($this->createRequest(self::IPV4_FIRST));

        $warning = [Level::Warning, McpOAuthRateLimiter::LOG_MESSAGE_LIMITER_UNAVAILABLE];
        self::assertSame(
            [$warning, $warning],
            array_map(static fn (LogRecord $record): array => [$record->level, $record->message], $this->logHandler->getRecords()),
        );
    }

    /**
     * @return iterable<string, array{isAcquireFailing: bool}>
     */
    public static function unavailableLockDataProvider(): iterable
    {
        yield 'lock not acquired' => ['isAcquireFailing' => true];
        yield 'lock not released' => ['isAcquireFailing' => false];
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
        $this->logHandler = new TestHandler();

        return new McpOAuthRateLimiter(
            rateLimiterFactory: new RateLimiterFactory(
                config: ['id' => 'mcp_oauth_test', 'policy' => 'fixed_window', 'limit' => self::LIMIT, 'interval' => '1 minute'],
                storage: new InMemoryStorage(),
                lockFactory: $lockFactory,
            ),
            logger: new Logger(name: 'mcp_oauth_test', handlers: [$this->logHandler]),
        );
    }

    private function createRequest(string $clientIp): Request
    {
        return Request::create(uri: self::URI, server: [self::REMOTE_ADDR => $clientIp]);
    }

    private function createUnavailableStore(bool $isAcquireFailing): PersistingStoreInterface
    {
        return new readonly class($isAcquireFailing) implements PersistingStoreInterface {
            public function __construct(
                private bool $isAcquireFailing,
            ) {
            }

            public function save(Key $key): void
            {
                if ($this->isAcquireFailing) {
                    throw new RuntimeException('Redis is down.');
                }
            }

            public function delete(Key $key): void
            {
                if (false === $this->isAcquireFailing) {
                    throw new RuntimeException('Redis is down.');
                }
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
