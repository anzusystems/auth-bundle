<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\HttpClient;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\GithubSecretScanningKeyResolver;
use OpenSSLAsymmetricKey;
use Psr\Cache\CacheItemPoolInterface;
use RuntimeException;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Contracts\Service\ResetInterface;

final class GithubSecretScanningMockClientCallback implements ResetInterface
{
    public const string KEY_IDENTIFIER = 'test-key-1';
    public const string ROTATED_KEY_IDENTIFIER = 'test-key-2';

    /**
     * @var array<string, OpenSSLAsymmetricKey>
     */
    private array $privateKeys = [];

    /**
     * @var array<string, string>
     */
    private array $publicKeys = [];
    private bool $rotated = false;
    private bool $failing = false;
    private int $requests = 0;
    private mixed $recordAtLastRequest = null;

    public function __construct(
        private readonly CacheItemPoolInterface $cache,
    ) {
        foreach ([self::KEY_IDENTIFIER, self::ROTATED_KEY_IDENTIFIER] as $keyIdentifier) {
            $privateKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
            if (false === $privateKey) {
                throw new RuntimeException(sprintf('The test key could not be created: %s', (string) openssl_error_string()));
            }
            $this->privateKeys[$keyIdentifier] = $privateKey;
            $this->publicKeys[$keyIdentifier] = (string) (openssl_pkey_get_details($privateKey)['key'] ?? '');
        }
    }

    public function __invoke(string $method, string $url): MockResponse
    {
        ++$this->requests;
        $this->recordAtLastRequest = $this->cache->getItem(GithubSecretScanningKeyResolver::CACHE_KEY)->get();
        if ($this->failing) {
            return new MockResponse('', ['http_code' => Response::HTTP_INTERNAL_SERVER_ERROR]);
        }
        $keyIdentifiers = $this->rotated ? [self::KEY_IDENTIFIER, self::ROTATED_KEY_IDENTIFIER] : [self::KEY_IDENTIFIER];

        return new MockResponse((string) json_encode([
            'public_keys' => array_map(
                fn (string $keyIdentifier): array => ['key_identifier' => $keyIdentifier, 'key' => $this->publicKeys[$keyIdentifier], 'is_current' => true],
                $keyIdentifiers,
            ),
        ]));
    }

    public function sign(string $content, string $keyIdentifier): string
    {
        openssl_sign(data: $content, signature: $signature, private_key: $this->privateKeys[$keyIdentifier], algorithm: OPENSSL_ALGO_SHA256);

        return base64_encode((string) $signature);
    }

    public function rotate(): void
    {
        $this->rotated = true;
    }

    public function fail(): void
    {
        $this->failing = true;
    }

    public function countRequests(): int
    {
        return $this->requests;
    }

    public function getRecordAtLastRequest(): mixed
    {
        return $this->recordAtLastRequest;
    }

    public function reset(): void
    {
        $this->rotated = false;
        $this->failing = false;
        $this->requests = 0;
        $this->recordAtLastRequest = null;
    }
}
