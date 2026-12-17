<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningKeysUnavailableException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\HttpClient\GithubSecretScanningClient;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\GithubSecretScanningKeyDto;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\GithubSecretScanningKeysRecordDto;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Cache\InvalidArgumentException;

final class GithubSecretScanningKeyResolver
{
    use SerializerAwareTrait;

    public const string CACHE_KEY = 'github_secret_scanning_keys';
    public const int CACHE_TTL_SECONDS = 86_400;
    public const int REFETCH_INTERVAL_SECONDS = 300;

    public function __construct(
        private readonly GithubSecretScanningClient $client,
        private readonly CacheItemPoolInterface $cache,
    ) {
    }

    /**
     * @throws GithubSecretScanningKeysUnavailableException
     * @throws InvalidArgumentException
     * @throws SerializerException
     */
    public function resolvePublicKey(string $keyIdentifier): ?string
    {
        $record = $this->findRecord() ?? $this->fetchRecord(previous: null);
        $publicKey = $record->findKey($keyIdentifier);
        if (is_string($publicKey)) {
            return $publicKey;
        }
        if ($record->fetchedAt > AnzuApp::date()->modify(sprintf('-%d seconds', self::REFETCH_INTERVAL_SECONDS))) {
            if ($record->fetchFailed) {
                throw new GithubSecretScanningKeysUnavailableException();
            }

            return null;
        }

        return $this->fetchRecord(previous: $record)->findKey($keyIdentifier);
    }

    /**
     * @throws InvalidArgumentException
     */
    private function findRecord(): ?GithubSecretScanningKeysRecordDto
    {
        $item = $this->cache->getItem(self::CACHE_KEY);
        $value = $item->isHit() ? $item->get() : null;
        if (false === is_string($value)) {
            return null;
        }
        try {
            return $this->serializer->deserialize($value, GithubSecretScanningKeysRecordDto::class);
        } catch (SerializerException) {
            return null;
        }
    }

    /**
     * The attempt is stored before the download, so concurrent requests use the stored keys instead of downloading.
     *
     * @throws GithubSecretScanningKeysUnavailableException
     * @throws InvalidArgumentException
     * @throws SerializerException
     */
    private function fetchRecord(?GithubSecretScanningKeysRecordDto $previous): GithubSecretScanningKeysRecordDto
    {
        $publicKeys = $previous->publicKeys ?? [];
        $this->saveRecord($this->createRecord(publicKeys: $publicKeys, fetchFailed: empty($publicKeys)));
        try {
            $keys = $this->client->fetchKeys();
        } catch (GithubSecretScanningKeysUnavailableException $exception) {
            $this->saveRecord($this->createRecord(publicKeys: $publicKeys, fetchFailed: true));

            throw $exception;
        }
        $record = $this->createRecord(publicKeys: $keys->publicKeys, fetchFailed: false);
        $this->saveRecord($record);

        return $record;
    }

    /**
     * @param list<GithubSecretScanningKeyDto> $publicKeys
     */
    private function createRecord(array $publicKeys, bool $fetchFailed): GithubSecretScanningKeysRecordDto
    {
        return new GithubSecretScanningKeysRecordDto(fetchedAt: AnzuApp::date(), publicKeys: $publicKeys, fetchFailed: $fetchFailed);
    }

    /**
     * @throws InvalidArgumentException
     * @throws SerializerException
     */
    private function saveRecord(GithubSecretScanningKeysRecordDto $record): void
    {
        // Not signed: a forged key lets through only forged reports, and they revoke only a token their sender knows.
        $item = $this->cache->getItem(self::CACHE_KEY);
        $item->set($this->serializer->serialize($record));
        $item->expiresAfter(self::CACHE_TTL_SECONDS);
        $this->cache->save($item);
    }
}
