<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOpenCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\CommonBundle\ApiFilter\ApiParams;
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Throwable;

final class ApiAlertRepositoryTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    private const string ALPHA_NAME = 'Alpha';
    private const string BETA_NAME = 'Beta';
    private const string ALERT_FIRST = 'first';
    private const string ALERT_SECOND = 'second';
    private const string ALERT_THIRD = 'third';
    private const string ALERT_FOURTH = 'fourth';
    private const array ORDER_BY_ID = [
        'order' => [
            'id' => 'asc',
        ],
    ];

    /**
     * @param array<string, array<string, string>> $query
     * @param list<string> $expectedAlerts
     */
    #[DataProvider('apiParamsDataProvider')]
    public function testFindByApiParams(array $query, array $expectedAlerts): void
    {
        $alertIds = $this->createListedAlerts();

        $list = $this->getRepository()->findByApiParams($this->createApiParams($query));

        self::assertSame(
            array_map(static fn (string $alert): int => $alertIds[$alert], $expectedAlerts),
            CollectionHelper::traversableToIds(new ArrayCollection($list->getData())),
        );
        self::assertSame(count($expectedAlerts), $list->getTotalCount());
    }

    /**
     * @return iterable<string, array{query: array<string, array<string, string>>, expectedAlerts: list<string>}>
     */
    public static function apiParamsDataProvider(): iterable
    {
        yield 'status' => [
            'query' => [
                'filter_eq' => [
                    'status' => ApiAlertStatus::Open->value,
                ],
                ...self::ORDER_BY_ID,
            ],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'severities' => [
            'query' => ['filter_in' => ['severity' => 'high,low'], ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'rule' => [
            'query' => ['filter_eq' => ['rule' => TestCallVolumeRule::CODE], ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_FOURTH],
        ];
        yield 'channel' => [
            'query' => ['filter_eq' => ['channel' => ApiLogChannel::Mcp->value], ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'credential type' => [
            'query' => ['filter_eq' => ['credentialType' => 'oauth'], ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD],
        ];
        yield 'credential name' => [
            'query' => ['filter_eq' => ['credentialName' => self::BETA_NAME], ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD],
        ];
        yield 'user' => [
            'query' => ['filter_eq' => ['user' => (string) UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID], ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'last seen range' => [
            'query' => [
                'filter_gte' => ['lastSeenAt' => new DateTimeImmutable('-3 days')->format(DATE_ATOM)],
                'filter_lte' => ['lastSeenAt' => new DateTimeImmutable('+1 minute')->format(DATE_ATOM)],
                ...self::ORDER_BY_ID,
            ],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND],
        ];
        yield 'severity, high first' => [
            'query' => ['order' => ['severity' => 'desc', 'id' => 'asc']],
            'expectedAlerts' => [self::ALERT_THIRD, self::ALERT_FOURTH, self::ALERT_FIRST, self::ALERT_SECOND],
        ];
        yield 'id descending' => [
            'query' => ['order' => ['id' => 'desc']],
            'expectedAlerts' => [self::ALERT_FOURTH, self::ALERT_THIRD, self::ALERT_SECOND, self::ALERT_FIRST],
        ];
    }

    /**
     * @param array<string, array<string, string>> $query
     */
    #[DataProvider('refusedApiParamsDataProvider')]
    public function testFindByApiParamsIsRefused(array $query): void
    {
        $repository = $this->getRepository();
        $apiParams = $this->createApiParams($query);

        foreach ([$repository->findByApiParams(...), $repository->findByApiParamsWithInfiniteListing(...)] as $find) {
            try {
                $find($apiParams);
                self::fail('The API params must be refused.');
            } catch (Throwable $exception) {
                self::assertInstanceOf(BadRequestHttpException::class, $exception);
            }
        }
    }

    /**
     * @return iterable<string, array{query: array<string, array<string, string>>}>
     */
    public static function refusedApiParamsDataProvider(): iterable
    {
        yield 'unknown filter' => ['query' => ['filter_eq' => ['note' => 'example']]];
        yield 'unknown order' => ['query' => ['order' => ['note' => 'asc']]];
        yield 'removed owner confirmation filter' => ['query' => ['filter_eq' => ['ownerConfirmed' => 'true']]];
        yield 'unknown state' => ['query' => ['filter_eq' => ['state' => 'closed']]];
        yield 'unknown state in a list' => ['query' => ['filter_in' => ['state' => 'open,closed']]];
        yield 'state with another variant' => ['query' => ['filter_neq' => ['state' => 'open']]];
        yield 'state filtered twice' => ['query' => ['filter_eq' => ['state' => 'open'], 'filter_in' => ['state' => 'open,ok']]];
        yield 'unknown order direction' => ['query' => ['order' => ['severity' => 'sideways']]];
        yield 'unknown status' => ['query' => ['filter_eq' => ['status' => 'closed']]];
        yield 'last seen that is no date' => ['query' => ['filter_gte' => ['lastSeenAt' => 'yesterday-ish']]];
    }

    public function testFindAllVisibleToOwner(): void
    {
        $connection = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();
        $otherConnection = $this->createToken(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();
        $visibleIds = [];
        for ($hours = 1; $hours <= AbstractApiAlert::OWNER_LIST_LIMIT + 1; ++$hours) {
            $visibleIds[] = (int) $this->createNotifiedAlert($connection, sprintf('-%d hours', $hours))->getId();
        }
        $this->createAlert(connection: $connection, lastSeenAt: AnzuApp::date());
        $this->createNotifiedAlert($connection, sprintf('-%d days', AbstractApiAlert::OWNER_VISIBLE_DAYS + 1));
        $this->createNotifiedAlert(connection: $otherConnection, lastSeenAtOffset: '-1 minute', userId: UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);

        $list = $this->getRepository()->findAllVisibleToOwner(owner: $this->getUser(UserFixtures::TOKEN_MANAGER_ID), apiParams: $this->createApiParams([]));

        self::assertSame(array_slice($visibleIds, 0, AbstractApiAlert::OWNER_LIST_LIMIT), CollectionHelper::traversableToIds(new ArrayCollection($list->getData())));
        self::assertSame(AbstractApiAlert::OWNER_LIST_LIMIT, $list->getTotalCount());
    }

    /**
     * @param array<string, array<string, string>> $query
     * @param list<ApiAlertState> $expectedStates
     */
    #[DataProvider('stateDataProvider')]
    public function testStateFilter(array $query, array $expectedStates): void
    {
        $this->createAlertOfEveryState();
        $repository = $this->getRepository();
        $apiParams = $this->createApiParams($query);

        foreach ([
            $repository->findByApiParams($apiParams),
            $repository->findAllVisibleToOwner(owner: $this->getUser(UserFixtures::TOKEN_MANAGER_ID), apiParams: $apiParams),
        ] as $list) {
            self::assertSame(
                $expectedStates,
                array_map(static fn (AbstractApiAlert $alert): ApiAlertState => $alert->getState(), $list->getData()),
            );
        }
    }

    /**
     * @return iterable<string, array{query: array<string, array<string, string>>, expectedStates: list<ApiAlertState>}>
     */
    public static function stateDataProvider(): iterable
    {
        yield 'every state' => [
            'query' => self::ORDER_BY_ID,
            'expectedStates' => ApiAlertState::cases(),
        ];
        foreach (ApiAlertState::cases() as $state) {
            yield 'state ' . $state->value => [
                'query' => ['filter_eq' => ['state' => $state->value], ...self::ORDER_BY_ID],
                'expectedStates' => [$state],
            ];
        }
        yield 'open and confirmed by the owner' => [
            'query' => ['filter_in' => ['state' => 'open,ownerConfirmed'], ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Open, ApiAlertState::OwnerConfirmed],
        ];
        yield 'disconnected by anyone' => [
            'query' => ['filter_in' => ['state' => 'autoDisconnected,disconnected'], ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Disconnected, ApiAlertState::AutoDisconnected],
        ];
        yield 'open and resolved' => [
            'query' => ['filter_in' => ['state' => 'ok,open'], ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Open, ApiAlertState::Ok],
        ];
    }

    /**
     * @param array<string, array<string, string>> $query
     */
    #[DataProvider('refusedOwnerApiParamsDataProvider')]
    public function testFindAllVisibleToOwnerIsRefused(array $query): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->getRepository()->findAllVisibleToOwner(owner: $this->getUser(UserFixtures::TOKEN_MANAGER_ID), apiParams: $this->createApiParams($query));
    }

    /**
     * @return iterable<string, array{query: array<string, array<string, string>>}>
     */
    public static function refusedOwnerApiParamsDataProvider(): iterable
    {
        yield 'another filter' => ['query' => ['filter_eq' => ['status' => ApiAlertStatus::Open->value]]];
        yield 'unknown state' => ['query' => ['filter_eq' => ['state' => 'closed']]];
        yield 'state with another variant' => ['query' => ['filter_notIn' => ['state' => 'open']]];
        yield 'state filtered twice' => ['query' => ['filter_eq' => ['state' => 'open'], 'filter_in' => ['state' => 'open,ok']]];
    }

    public function testCountOpenBySeverity(): void
    {
        $connection = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();
        $this->createAlert(connection: $connection, severity: ApiAlertSeverity::High);
        $this->createAlert(connection: $connection, rule: TestNewCountryRule::CODE, severity: ApiAlertSeverity::High);
        $this->createAlert(connection: $connection, rule: TestRevocationRule::CODE, severity: ApiAlertSeverity::Medium);
        $this->createAlert(
            connection: $connection,
            status: ApiAlertStatus::Resolved,
            resolution: ApiAlertResolution::Ok,
            severity: ApiAlertSeverity::Low,
            resolvedAt: AnzuApp::date(),
        );

        self::assertEquals(
            new ApiAlertOpenCounts(high: 2, medium: 1, low: 0),
            $this->getRepository()->countOpenBySeverity(ApiLogChannel::Mcp),
        );
    }

    /**
     * @return array<string, int>
     */
    private function createListedAlerts(): array
    {
        $first = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();
        $third = $this->createGrant(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->getMcpConnection();
        $fourth = $this->createToken(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();
        $now = AnzuApp::date();

        return [
            self::ALERT_FIRST => (int) $this->createAlert(
                connection: $first,
                lastSeenAt: $now->modify('-1 hour'),
                credentialName: self::ALPHA_NAME,
            )->getId(),
            self::ALERT_SECOND => (int) $this->createAlert(
                connection: $first,
                rule: TestNewCountryRule::CODE,
                status: ApiAlertStatus::Resolved,
                resolution: ApiAlertResolution::Ok,
                severity: ApiAlertSeverity::Low,
                lastSeenAt: $now->modify('-2 days'),
                resolvedAt: $now,
                ownerNotifiedAt: $now,
                ownerConfirmedAt: $now,
                credentialName: self::ALPHA_NAME,
            )->getId(),
            self::ALERT_THIRD => (int) $this->createAlert(
                connection: $third,
                userId: UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
                rule: TestRevocationRule::CODE,
                severity: ApiAlertSeverity::High,
                lastSeenAt: $now->modify('-10 days'),
                credentialName: self::BETA_NAME,
            )->getId(),
            self::ALERT_FOURTH => (int) $this->createAlert(
                connection: $fourth,
                userId: UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
                severity: ApiAlertSeverity::High,
                lastSeenAt: $now->modify('-20 days'),
            )->getId(),
        ];
    }

    private function createAlertOfEveryState(): void
    {
        $connection = $this->createToken(UserFixtures::TOKEN_MANAGER_ID)->personalAccessToken->getMcpConnection();
        $now = AnzuApp::date();
        foreach (ApiAlertState::cases() as $index => $state) {
            $lastSeenAt = $now->modify(sprintf('-%d hours', $index + 1));
            $resolution = $state->getResolution();
            $this->createAlert(
                connection: $connection,
                status: $resolution instanceof ApiAlertResolution ? ApiAlertStatus::Resolved : ApiAlertStatus::Open,
                resolution: $resolution,
                lastSeenAt: $lastSeenAt,
                resolvedAt: $resolution instanceof ApiAlertResolution ? $lastSeenAt : null,
                ownerNotifiedAt: $lastSeenAt,
                ownerConfirmedAt: $state->is(ApiAlertState::OwnerConfirmed) ? $lastSeenAt : null,
            );
        }
    }

    private function createNotifiedAlert(
        McpConnection $connection,
        string $lastSeenAtOffset,
        int $userId = UserFixtures::TOKEN_MANAGER_ID,
    ): AbstractApiAlert {
        $lastSeenAt = AnzuApp::date()->modify($lastSeenAtOffset);

        return $this->createAlert(connection: $connection, userId: $userId, lastSeenAt: $lastSeenAt, ownerNotifiedAt: $lastSeenAt);
    }

    /**
     * @param array<string, array<string, string>> $query
     */
    private function createApiParams(array $query): ApiParams
    {
        return new ApiParams()
            ->setFromRequest(Request::create(uri: '/', parameters: $query))
            ->setBigTable(false)
        ;
    }

    private function getRepository(): ApiAlertRepository
    {
        return self::getContainer()->get(ApiAlertRepository::class);
    }
}
