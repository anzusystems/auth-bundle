<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Builder\ApiAlertDetectionContextBuilder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertConnectionType;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertConnectionActivity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertDetectionContext;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertHistoryResolver;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFailureReason;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHistory;
use AnzuSystems\CommonBundle\Domain\ApiUsage\Model\ApiUsageConnectionHour;
use AnzuSystems\CommonBundle\Log\Model\ApiLogHourlyGroup;
use AnzuSystems\CommonBundle\Log\Model\ApiLogValueCount;
use AnzuSystems\CommonBundle\Log\Resolver\UserAgentFamilyResolver;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Cache\CacheItemPoolInterface;

final class ApiAlertDetectionContextBuilderTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    private const string NEWEST_NAME = 'Newest name';
    private const string CLIENT_NAME = 'Example client';
    private const string ASN_B = '15169';
    private const string IP_FORMAT = '192.0.2.%d';
    private const string USER_AGENT = 'Claude-User/1.0';
    private const string USER_AGENT_FAMILY = 'claude-user';
    private const string THIRD_COUNTRY = 'HU';

    public function testWindowHours(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $hour = $this->createWindowHour();
        $previousHour = $hour->modify('-1 hour');
        $newestLastAt = $hour->modify('+50 minutes');

        $context = $this->buildContext(
            $previousHour,
            $this->createGroup(
                connection: $connection,
                hour: $hour,
                toolCalls: 3,
                operation: self::ALERT_OPERATION,
                lastAt: $hour->modify('+10 minutes'),
                credentialName: 'Older name',
                countries: [
                    new ApiLogValueCount(value: self::COUNTRY, count: 2),
                    new ApiLogValueCount(value: self::THIRD_COUNTRY, count: 3),
                    new ApiLogValueCount(value: null, count: 1),
                ],
                asns: [new ApiLogValueCount(value: self::BATCH_ASN, count: 2), new ApiLogValueCount(value: self::ASN_B, count: 4)],
                ips: $this->createIps([5 => 5, 6 => 4, 7 => 3, 8 => 3, 9 => 3, 10 => 2, 11 => 1, 12 => 1]),
                userAgents: [new ApiLogValueCount(value: 'Mozilla/5.0 (X11; Linux x86_64)', count: 2)],
                failureReasons: [new ApiLogValueCount(value: McpTokenFailureReason::InvalidSecret->value, count: 1)],
                contextIds: ['context-1', 'context-2', 'context-3'],
                responseBytesSum: 100,
                denied: 1,
            ),
            $this->createGroup(
                connection: $connection,
                hour: $hour,
                toolCalls: 4,
                operation: self::OTHER_OPERATION,
                lastAt: $newestLastAt,
                credentialName: self::NEWEST_NAME,
                countries: [new ApiLogValueCount(value: self::OTHER_COUNTRY, count: 5), new ApiLogValueCount(value: self::COUNTRY, count: 1)],
                asns: [new ApiLogValueCount(value: null, count: 1), new ApiLogValueCount(value: self::BATCH_ASN, count: 3)],
                ips: $this->createIps([1 => 10, 2 => 9, 3 => 8, 4 => 7, 5 => 1, 6 => 1]),
                userAgents: [new ApiLogValueCount(value: self::USER_AGENT, count: 3)],
                failureReasons: [new ApiLogValueCount(value: McpTokenFailureReason::InvalidSecret->value, count: 2), new ApiLogValueCount(value: McpTokenFailureReason::Revoked->value, count: 1)],
                contextIds: ['context-4', 'context-7', 'context-8'],
                responseBytesSum: 50,
                limited: 2,
            ),
            $this->createGroup(connection: $connection, hour: $previousHour, toolCalls: 2),
        );

        $windowHours = $this->getActivity(context: $context, connection: $connection)->windowHours;
        self::assertCount(2, $windowHours);
        self::assertEquals($previousHour, $windowHours[0]->hour);
        self::assertSame(2, $windowHours[0]->calls);
        $windowHour = $windowHours[1];
        self::assertEquals($hour, $windowHour->hour);
        self::assertSame(7, $windowHour->calls);
        self::assertSame([self::OTHER_OPERATION => 4, self::ALERT_OPERATION => 3], $windowHour->operationCalls);
        self::assertSame(150, $windowHour->responseBytes);
        self::assertSame(1, $windowHour->denied);
        self::assertSame(2, $windowHour->limited);
        self::assertSame([McpTokenFailureReason::InvalidSecret->value => 3, McpTokenFailureReason::Revoked->value => 1], $windowHour->failureReasons);
        self::assertSame([self::OTHER_COUNTRY, self::THIRD_COUNTRY, self::COUNTRY, null], $windowHour->countries);
        self::assertSame([(int) self::BATCH_ASN, (int) self::ASN_B, null], $windowHour->asns);
        self::assertSame([self::USER_AGENT_FAMILY, UserAgentFamilyResolver::FAMILY_BROWSER], $windowHour->userAgentFamilies);
        self::assertSame(
            array_map(static fn (int $index): string => sprintf(self::IP_FORMAT, $index), range(1, 12)),
            $windowHour->ips,
        );
        self::assertSame(['context-4', 'context-7', 'context-8', 'context-1', 'context-2', 'context-3'], $windowHour->contextIds);
        self::assertSame(self::NEWEST_NAME, $windowHour->credentialName);
        self::assertEquals($newestLastAt, $windowHour->lastAt);
    }

    public function testHistoryAndKnownValues(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $windowFrom = $this->createWindowHour();
        $oldestHour = $windowFrom->modify(sprintf('-%d days', self::HISTORY_DAYS + 1));
        $limitedHour = $windowFrom->modify('-3 days');
        $historyHour = $windowFrom->modify('-2 days');
        $this->insertHourly(
            $this->createGroup(connection: $connection, hour: $oldestHour, toolCalls: 5, countries: [new ApiLogValueCount(value: 'AT', count: 5)]),
            $this->createGroup(connection: $connection, hour: $limitedHour, toolCalls: 0, limited: 2),
            $this->createGroup(
                connection: $connection,
                hour: $historyHour,
                toolCalls: 3,
                operation: self::ALERT_OPERATION,
                countries: [new ApiLogValueCount(value: self::COUNTRY, count: 3)],
                asns: [new ApiLogValueCount(value: self::BATCH_ASN, count: 3)],
                userAgents: [new ApiLogValueCount(value: self::USER_AGENT, count: 3)],
            ),
            $this->createGroup(
                connection: $connection,
                hour: $historyHour,
                toolCalls: 4,
                operation: self::OTHER_OPERATION,
                countries: [new ApiLogValueCount(value: self::OTHER_COUNTRY, count: 4)],
            ),
            $this->createGroup(connection: $connection, hour: $windowFrom, toolCalls: 7, countries: [new ApiLogValueCount(value: 'PL', count: 7)]),
        );

        $activity = $this->getActivity(
            context: $this->buildContext($windowFrom, $this->createGroup(connection: $connection, hour: $windowFrom)),
            connection: $connection,
        );

        self::assertEquals(
            [
                new ApiUsageConnectionHour(hour: $limitedHour, calls: 0, operationCalls: [], limited: 2),
                new ApiUsageConnectionHour(hour: $historyHour, calls: 7, operationCalls: [self::ALERT_OPERATION => 3], limited: 0),
            ],
            $activity->historyHours,
        );
        self::assertEqualsCanonicalizing([self::COUNTRY, self::OTHER_COUNTRY], $activity->knownCountries);
        self::assertSame([(int) self::BATCH_ASN], $activity->knownAsns);
        self::assertSame([self::USER_AGENT_FAMILY], $activity->knownUserAgentFamilies);
    }

    public function testHistoryIsCached(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $windowFrom = $this->createWindowHour();
        $firstHistoryHour = $windowFrom->modify('-2 days');
        $this->insertHourly($this->createGroup(
            connection: $connection,
            hour: $firstHistoryHour,
            countries: [new ApiLogValueCount(value: self::COUNTRY, count: 1)],
        ));
        $first = $this->buildActivity(connection: $connection, windowFrom: $windowFrom);
        $cached = $this->getHistoryCache()->getItem($this->createHistoryCacheKey(connection: $connection, windowFrom: $windowFrom))->get();

        $newHistoryHour = $windowFrom->modify('-1 day');
        $this->insertHourly($this->createGroup(connection: $connection, hour: $newHistoryHour));
        $second = $this->buildActivity(connection: $connection, windowFrom: $windowFrom);
        $later = $this->buildActivity(connection: $connection, windowFrom: $windowFrom->modify('+1 hour'));

        self::assertInstanceOf(ApiUsageConnectionHistory::class, $cached);
        self::assertEquals($first->historyHours, $cached->hours);
        self::assertEquals($first->historyHours, $second->historyHours);
        self::assertEquals(
            [$firstHistoryHour, $newHistoryHour],
            array_map(static fn (ApiUsageConnectionHour $hour): DateTimeImmutable => $hour->hour, $later->historyHours),
        );
    }

    public function testCachedValueOfAnotherTypeIsAMiss(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $windowFrom = $this->createWindowHour();
        $historyHour = $windowFrom->modify('-2 days');
        $this->insertHourly($this->createGroup(connection: $connection, hour: $historyHour));
        $cache = $this->getHistoryCache();
        $item = $cache->getItem($this->createHistoryCacheKey(connection: $connection, windowFrom: $windowFrom));
        $cache->save($item->set(['hours' => [], 'countries' => [], 'asns' => [], 'userAgentFamilies' => []]));

        $activity = $this->buildActivity(connection: $connection, windowFrom: $windowFrom);

        self::assertEquals(
            [$historyHour],
            array_map(static fn (ApiUsageConnectionHour $hour): DateTimeImmutable => $hour->hour, $activity->historyHours),
        );
        self::assertInstanceOf(ApiUsageConnectionHistory::class, $cache->getItem($item->getKey())->get());
    }

    public function testClientConnectionsByAsn(): void
    {
        $connections = [
            $this->createPersonalAccessTokenConnection(),
            $this->createPersonalAccessTokenConnection(),
            $this->createPersonalAccessTokenConnection(),
            $this->createPersonalAccessTokenConnection(),
        ];
        $hour = $this->createWindowHour();
        $nextHour = $hour->modify('+1 hour');
        $lastHour = $hour->modify('+2 hours');
        $groups = [
            ...array_map(
                fn (McpConnection $connection): ApiLogHourlyGroup => $this->createClientGroup(connection: $connection, hour: $hour, asn: self::BATCH_ASN),
                array_slice(array: $connections, offset: 0, length: 3),
            ),
            $this->createClientGroup(connection: $connections[3], hour: $hour, asn: self::ASN_B),
            $this->createClientGroup(connection: $connections[0], hour: $nextHour, asn: null),
            $this->createClientGroup(connection: $connections[0], hour: $lastHour, asn: null),
            $this->createClientGroup(connection: $connections[1], hour: $lastHour, asn: null),
        ];
        $builder = $this->getBuilder();
        $batchGroups = new ArrayCollection([$groups[0]]);

        $context = $builder->build(
            channel: ApiLogChannel::Mcp,
            windowFrom: $hour,
            groups: $batchGroups,
            connections: $this->getConnectionResolver()->resolveActiveConnections($batchGroups),
            clientConnectionCounts: $builder->buildClientConnectionCounts(new ArrayCollection($groups)),
            historyOperations: [],
        );

        self::assertSame(3, $context->countClientConnectionsByAsn(connection: $connections[0], hour: $hour, asn: (int) self::BATCH_ASN));
        self::assertSame(1, $context->countClientConnectionsByAsn(connection: $connections[0], hour: $hour, asn: (int) self::ASN_B));
        self::assertSame(0, $context->countClientConnectionsByAsn(connection: $connections[0], hour: $nextHour, asn: (int) self::BATCH_ASN));
        self::assertSame(1, $context->countClientConnectionsByAsn(connection: $connections[0], hour: $nextHour, asn: null));
        self::assertSame(2, $context->countClientConnectionsByAsn(connection: $connections[0], hour: $lastHour, asn: null));
    }

    /**
     * @param list<string> $hourOffsets
     */
    #[DataProvider('learningDataProvider')]
    public function testLearning(array $hourOffsets, ?string $country, ?string $userAgent, bool $expectedLearning): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $windowFrom = $this->createWindowHour();
        foreach ($hourOffsets as $hourOffset) {
            $this->insertHourly($this->createGroup(
                connection: $connection,
                hour: $windowFrom->modify($hourOffset),
                countries: is_string($country) ? [new ApiLogValueCount(value: $country, count: 1)] : [],
                userAgents: is_string($userAgent) ? [new ApiLogValueCount(value: $userAgent, count: 1)] : [],
            ));
        }

        $activity = $this->buildActivity(connection: $connection, windowFrom: $windowFrom);

        self::assertSame($expectedLearning, $activity->learning);
    }

    /**
     * @return iterable<string, array{hourOffsets: list<string>, country: string|null, userAgent: string|null, expectedLearning: bool}>
     */
    public static function learningDataProvider(): iterable
    {
        $row = ['hourOffsets' => ['-7 days'], 'country' => self::COUNTRY, 'userAgent' => null, 'expectedLearning' => false];

        yield 'first hour 6 days and 23 hours before the window' => [...$row, 'hourOffsets' => ['-167 hours'], 'expectedLearning' => true];
        yield 'first hour 7 days before the window' => $row;
        yield 'no summary row' => [...$row, 'hourOffsets' => [], 'expectedLearning' => true];
        yield 'used only before the history window' => [...$row, 'hourOffsets' => [sprintf('-%d days', self::HISTORY_DAYS + 1)], 'expectedLearning' => true];
        yield 'used again a few hours ago after a break longer than the history' => [...$row, 'hourOffsets' => ['-40 days', '-3 hours'], 'expectedLearning' => true];
        yield 'used once a week' => [...$row, 'hourOffsets' => ['-14 days', '-7 days']];
        yield 'history with a program and no country' => [...$row, 'country' => null, 'userAgent' => self::USER_AGENT];
        yield 'history without a country and a program' => [...$row, 'country' => null, 'expectedLearning' => true];
    }

    #[DataProvider('connectionStateDataProvider')]
    public function testConnectionState(
        McpAuthMethod $authMethod,
        int $userId,
        ?bool $redirectUriLoopback,
        ?ApiAlertConnectionType $expectedType,
        bool $expectedProtected,
    ): void {
        $connection = $this->createConnection(authMethod: $authMethod, userId: $userId, redirectUriLoopback: $redirectUriLoopback, isRevoked: false);

        $activity = $this->buildActivity(connection: $connection, windowFrom: $this->createWindowHour());
        $alertConnection = $this->getConnectionResolver()->resolveConnection($connection);

        self::assertSame($expectedType, $activity->connectionType);
        self::assertSame($expectedProtected, $activity->ownerProtected);
        self::assertNotNull($alertConnection);
        self::assertFalse($alertConnection->revoked);
        self::assertSame($userId, $alertConnection->ownerId);
    }

    /**
     * @return iterable<string, array{
     *     authMethod: McpAuthMethod,
     *     userId: int,
     *     redirectUriLoopback: bool|null,
     *     expectedType: ApiAlertConnectionType|null,
     *     expectedProtected: bool,
     * }>
     */
    public static function connectionStateDataProvider(): iterable
    {
        $row = [
            'authMethod' => McpAuthMethod::PersonalAccessToken,
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'redirectUriLoopback' => null,
            'expectedType' => ApiAlertConnectionType::Local,
            'expectedProtected' => false,
        ];

        yield 'personal access token' => $row;
        yield 'grant with a loopback redirect URI' => [
            ...$row,
            'authMethod' => McpAuthMethod::OAuth,
            'redirectUriLoopback' => true,
        ];
        yield 'grant with a web redirect URI' => [
            ...$row,
            'authMethod' => McpAuthMethod::OAuth,
            'redirectUriLoopback' => false,
            'expectedType' => ApiAlertConnectionType::Hosted,
        ];
        yield 'grant created before the redirect URI kind was stored' => [
            ...$row,
            'authMethod' => McpAuthMethod::OAuth,
            'expectedType' => null,
        ];
        yield 'protected owner' => [...$row, 'userId' => UserFixtures::SUPER_ADMIN_ID, 'expectedProtected' => true];
    }

    public function testRevokedConnectionIsSkipped(): void
    {
        $connection = $this->createConnection(
            authMethod: McpAuthMethod::PersonalAccessToken,
            userId: UserFixtures::TOKEN_MANAGER_ID,
            redirectUriLoopback: null,
            isRevoked: true,
        );
        $hour = $this->createWindowHour();

        $context = $this->buildContext($hour, $this->createGroup(connection: $connection, hour: $hour));

        self::assertSame([], $context->connections);
        self::assertTrue($this->getConnectionResolver()->resolveConnection($connection)?->revoked);
    }

    public function testGroupsWithoutAKnownConnectionAreSkipped(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $hour = $this->createWindowHour();
        $missingConnection = new McpConnection(authMethod: McpAuthMethod::PersonalAccessToken, id: PHP_INT_MAX, clientId: null, clientName: self::CLIENT_NAME);

        $context = $this->buildContext(
            $hour,
            $this->createGroup(connection: $connection, hour: $hour),
            $this->createGroup(connection: null, hour: $hour),
            $this->createGroup(connection: $missingConnection, hour: $hour),
        );

        self::assertSame([$connection->getKey()], array_keys($context->connections));
    }

    private function buildContext(DateTimeImmutable $windowFrom, ApiLogHourlyGroup ...$groups): ApiAlertDetectionContext
    {
        $builder = $this->getBuilder();
        $groupCollection = new ArrayCollection(array_values($groups));

        return $builder->build(
            channel: ApiLogChannel::Mcp,
            windowFrom: $windowFrom,
            groups: $groupCollection,
            connections: $this->getConnectionResolver()->resolveActiveConnections($groupCollection),
            clientConnectionCounts: $builder->buildClientConnectionCounts($groupCollection),
            historyOperations: [self::ALERT_OPERATION],
        );
    }

    private function buildActivity(McpConnection $connection, DateTimeImmutable $windowFrom): ApiAlertConnectionActivity
    {
        return $this->getActivity(
            context: $this->buildContext($windowFrom, $this->createGroup(connection: $connection, hour: $windowFrom)),
            connection: $connection,
        );
    }

    private function getActivity(ApiAlertDetectionContext $context, McpConnection $connection): ApiAlertConnectionActivity
    {
        $activity = $context->connections[$connection->getKey()] ?? null;
        self::assertInstanceOf(ApiAlertConnectionActivity::class, $activity);

        return $activity;
    }

    private function createClientGroup(McpConnection $connection, DateTimeImmutable $hour, ?string $asn): ApiLogHourlyGroup
    {
        return $this->createGroup(
            connection: $connection,
            hour: $hour,
            credentialName: self::CLIENT_NAME,
            asns: [new ApiLogValueCount(value: $asn, count: 1)],
        );
    }

    /**
     * @param array<int, int> $countsByLastOctet
     *
     * @return list<ApiLogValueCount>
     */
    private function createIps(array $countsByLastOctet): array
    {
        $ips = [];
        foreach ($countsByLastOctet as $lastOctet => $count) {
            $ips[] = new ApiLogValueCount(value: sprintf(self::IP_FORMAT, $lastOctet), count: $count);
        }

        return $ips;
    }

    private function createConnection(McpAuthMethod $authMethod, int $userId, ?bool $redirectUriLoopback, bool $isRevoked): McpConnection
    {
        if ($authMethod->is(McpAuthMethod::PersonalAccessToken)) {
            $personalAccessToken = $this->createToken($userId)->personalAccessToken;
            if ($isRevoked) {
                self::getContainer()->get(PersonalAccessTokenFacade::class)->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser());
            }

            return $personalAccessToken->getMcpConnection();
        }
        $redirectUri = false === $redirectUriLoopback
            ? McpOAuthClientMetadataMockClientCallback::WEB_REDIRECT_URI
            : McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI;
        $connection = $this->createGrant(userId: $userId, redirectUri: $redirectUri)->getMcpConnection();
        if (null === $redirectUriLoopback) {
            $this->getDbalConnection()->update(
                table: McpOAuthTestConfiguration::GRANT_TABLE,
                data: [McpOAuthTestConfiguration::GRANT_COLUMN_REDIRECT_URI_LOOPBACK => null],
                criteria: ['id' => $connection->id],
            );
        }

        return $connection;
    }

    private function getBuilder(): ApiAlertDetectionContextBuilder
    {
        return self::getContainer()->get(ApiAlertDetectionContextBuilder::class);
    }

    private function getConnectionResolver(): ApiAlertConnectionResolver
    {
        return self::getContainer()->get(ApiAlertConnectionResolver::class);
    }

    private function createHistoryCacheKey(McpConnection $connection, DateTimeImmutable $windowFrom): string
    {
        return sprintf(
            ApiAlertHistoryResolver::CACHE_KEY_FORMAT,
            ApiLogChannel::Mcp->value,
            $windowFrom->getTimestamp(),
            $connection->authMethod->value,
            $connection->id,
        );
    }

    private function getHistoryCache(): CacheItemPoolInterface
    {
        return self::getContainer()->get(McpOAuthTestConfiguration::API_ALERT_HISTORY_CACHE_POOL);
    }
}
