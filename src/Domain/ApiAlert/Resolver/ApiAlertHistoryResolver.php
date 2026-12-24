<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver;

use AnzuSystems\CommonBundle\Domain\ApiUsage\Finder\ApiUsageHourlyFinder;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHistory;
use AnzuSystems\CommonBundle\Log\Model\ApiLogCredential;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;

/**
 * The history ends at the start of the window and does not change later, so the runs of one window share it.
 */
final readonly class ApiAlertHistoryResolver
{
    public const int HISTORY_CACHE_TTL_SECONDS = 3_600;
    public const string CACHE_KEY_FORMAT = 'api_alert_history.%s.%d.%s.%d';

    public function __construct(
        private ApiUsageHourlyFinder $finder,
        private ?CacheItemPoolInterface $cache,
    ) {
    }

    /**
     * @param Collection<int, ApiLogCredential> $credentials
     * @param list<string> $operations
     *
     * @return Collection<string, ApiUsageConnectionHistory> by ApiLogCredential::getKey()
     */
    public function resolveHistories(
        ApiLogChannel $channel,
        DateTimeImmutable $windowFrom,
        DateTimeImmutable $historyFrom,
        Collection $credentials,
        array $operations,
    ): Collection {
        if (null === $this->cache) {
            return $this->finder->findConnectionHistories(
                channel: $channel,
                credentials: $credentials,
                from: $historyFrom,
                until: $windowFrom,
                operations: $operations,
            );
        }
        $cacheKeys = [];
        foreach ($credentials as $credential) {
            $cacheKeys[$credential->getKey()] = $this->createCacheKey(channel: $channel, windowFrom: $windowFrom, credential: $credential);
        }
        /** @var array<string, CacheItemInterface> $items */
        $items = [...$this->cache->getItems(array_values($cacheKeys))];
        /** @var Collection<string, ApiUsageConnectionHistory> $histories */
        $histories = new ArrayCollection();
        /** @var Collection<int, ApiLogCredential> $missing */
        $missing = new ArrayCollection();
        foreach ($credentials as $credential) {
            $item = $items[$cacheKeys[$credential->getKey()]];
            $cached = $item->isHit() ? $item->get() : null;
            if ($cached instanceof ApiUsageConnectionHistory) {
                $histories->set($credential->getKey(), $cached);

                continue;
            }
            $missing->add($credential);
        }
        if ($missing->isEmpty()) {
            return $histories;
        }
        $found = $this->finder->findConnectionHistories(
            channel: $channel,
            credentials: $missing,
            from: $historyFrom,
            until: $windowFrom,
            operations: $operations,
        );
        foreach ($found as $key => $history) {
            $histories->set($key, $history);
            $item = $items[$cacheKeys[$key]];
            $item->set($history);
            $item->expiresAfter(self::HISTORY_CACHE_TTL_SECONDS);
            $this->cache->saveDeferred($item);
        }
        $this->cache->commit();

        return $histories;
    }

    private function createCacheKey(ApiLogChannel $channel, DateTimeImmutable $windowFrom, ApiLogCredential $credential): string
    {
        return sprintf(
            self::CACHE_KEY_FORMAT,
            $channel->value,
            $windowFrom->getTimestamp(),
            $credential->type->value,
            $credential->id,
        );
    }
}
