<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertOpenCounts;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\AbstractApiAlertFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\ApiAlertFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\ApiAlertMyFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use Doctrine\Common\Collections\ArrayCollection;
use PHPUnit\Framework\Attributes\DataProvider;

final class ApiAlertRepositoryTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    private const string ALPHA_NAME = 'Alpha';
    private const string BETA_NAME = 'Beta';
    private const string ALERT_FIRST = 'first';
    private const string ALERT_SECOND = 'second';
    private const string ALERT_THIRD = 'third';
    private const string ALERT_FOURTH = 'fourth';
    private const string QUERY_DATE_FORMAT = 'Y-m-d\TH:i:s.u\Z';
    private const array ORDER_BY_ID = [
        'order' => [
            'id' => 'asc',
        ],
    ];

    /**
     * @param array<string, mixed> $query
     * @param list<string> $expectedAlerts
     */
    #[DataProvider('filterDataProvider')]
    public function testFindByFilter(array $query, array $expectedAlerts): void
    {
        $alertIds = $this->createListedAlerts();

        $list = $this->getRepository()->findByFilter($this->deserialize(query: $query, filterClass: ApiAlertFilterDto::class));

        self::assertSame(
            array_map(static fn (string $alert): int => $alertIds[$alert], $expectedAlerts),
            CollectionHelper::traversableToIds(new ArrayCollection($list->getData())),
        );
        self::assertSame(count($expectedAlerts), $list->getTotalCount());
    }

    /**
     * @return iterable<string, array{query: array<string, mixed>, expectedAlerts: list<string>}>
     */
    public static function filterDataProvider(): iterable
    {
        yield 'without parameters, last seen first' => [
            'query' => [],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'open alerts' => [
            'query' => ['states' => 'open,ownerConfirmed', ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'severities' => [
            'query' => ['severities' => 'high,low', ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'rule' => [
            'query' => ['rule' => TestCallVolumeRule::CODE, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_FOURTH],
        ];
        yield 'channel' => [
            'query' => ['channel' => ApiLogChannel::Mcp->value, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'credential type' => [
            'query' => ['credentialType' => 'oauth', ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD],
        ];
        yield 'credential name' => [
            'query' => ['credentialName' => self::BETA_NAME, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD],
        ];
        yield 'credential name in another letter case' => [
            'query' => ['credentialName' => strtolower(self::BETA_NAME), ...self::ORDER_BY_ID],
            'expectedAlerts' => [],
        ];
        yield 'user' => [
            'query' => ['userId' => (string) UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'last seen range' => [
            'query' => [
                'lastSeenAtFrom' => new DateTimeImmutable('-3 days')->format(self::QUERY_DATE_FORMAT),
                'lastSeenAtTo' => new DateTimeImmutable('+1 minute')->format(self::QUERY_DATE_FORMAT),
                ...self::ORDER_BY_ID,
            ],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND],
        ];
        yield 'last seen from' => [
            'query' => ['lastSeenAtFrom' => new DateTimeImmutable('-15 days')->format(self::QUERY_DATE_FORMAT), ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND, self::ALERT_THIRD],
        ];
        yield 'last seen to' => [
            'query' => ['lastSeenAtTo' => new DateTimeImmutable('-1 day')->format(self::QUERY_DATE_FORMAT), ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'severity, high first' => [
            'query' => ['order' => ['severity' => 'desc', 'id' => 'asc']],
            'expectedAlerts' => [self::ALERT_THIRD, self::ALERT_FOURTH, self::ALERT_FIRST, self::ALERT_SECOND],
        ];
        yield 'severity only, the same severity with the newest id first' => [
            'query' => ['order' => ['severity' => 'desc']],
            'expectedAlerts' => [self::ALERT_FOURTH, self::ALERT_THIRD, self::ALERT_FIRST, self::ALERT_SECOND],
        ];
        yield 'severity, low first in upper case' => [
            'query' => ['order' => ['severity' => 'ASC', 'id' => 'ASC']],
            'expectedAlerts' => [self::ALERT_SECOND, self::ALERT_FIRST, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'last seen, oldest first' => [
            'query' => ['order' => ['lastSeenAt' => 'asc']],
            'expectedAlerts' => [self::ALERT_FOURTH, self::ALERT_THIRD, self::ALERT_SECOND, self::ALERT_FIRST],
        ];
        yield 'id descending' => [
            'query' => ['order' => ['id' => 'desc']],
            'expectedAlerts' => [self::ALERT_FOURTH, self::ALERT_THIRD, self::ALERT_SECOND, self::ALERT_FIRST],
        ];
    }

    public function testFindByFilterCountsEveryPage(): void
    {
        $alertIds = $this->createListedAlerts();

        $list = $this->getRepository()->findByFilter($this->deserialize(
            query: ['limit' => '2', 'offset' => '1', ...self::ORDER_BY_ID],
            filterClass: ApiAlertFilterDto::class,
        ));

        self::assertSame(
            [$alertIds[self::ALERT_SECOND], $alertIds[self::ALERT_THIRD]],
            CollectionHelper::traversableToIds(new ArrayCollection($list->getData())),
        );
        self::assertSame(4, $list->getTotalCount());
    }

    /**
     * @param array<string, string> $order
     */
    #[DataProvider('invalidOrderDataProvider')]
    public function testFindByFilterRejectsAnInvalidOrder(array $order): void
    {
        $filter = new ApiAlertFilterDto();
        $filter->order = $order;

        $this->expectException(ValidationException::class);

        $this->getRepository()->findByFilter($filter);
    }

    /**
     * @return iterable<string, array{order: array<string, string>}>
     */
    public static function invalidOrderDataProvider(): iterable
    {
        yield 'unknown field' => ['order' => ['note' => 'asc']];
        yield 'unknown direction' => ['order' => ['id' => 'sideways']];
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
        $otherVisibleId = (int) $this->createNotifiedAlert(
            connection: $otherConnection,
            lastSeenAtOffset: '-1 minute',
            userId: UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
        )->getId();
        $this->createNotifiedAlert(
            connection: $otherConnection,
            lastSeenAtOffset: sprintf('-%d days', AbstractApiAlert::OWNER_VISIBLE_DAYS + 1),
            userId: UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID,
        );

        $list = $this->getRepository()->findAllVisibleToOwner(owner: $this->getUser(UserFixtures::TOKEN_MANAGER_ID), filter: new ApiAlertMyFilterDto());
        $otherList = $this->getRepository()->findAllVisibleToOwner(
            owner: $this->getUser(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID),
            filter: new ApiAlertMyFilterDto(),
        );

        self::assertSame(
            array_slice(array: $visibleIds, offset: 0, length: AbstractApiAlert::OWNER_LIST_LIMIT),
            CollectionHelper::traversableToIds(new ArrayCollection($list->getData())),
        );
        self::assertSame(AbstractApiAlert::OWNER_LIST_LIMIT, $list->getTotalCount());
        self::assertSame([$otherVisibleId], CollectionHelper::traversableToIds(new ArrayCollection($otherList->getData())));
    }

    /**
     * @param array<string, mixed> $query
     * @param list<ApiAlertState> $expectedStates
     */
    #[DataProvider('stateDataProvider')]
    public function testStateFilter(array $query, array $expectedStates): void
    {
        $this->createAlertOfEveryState();
        $repository = $this->getRepository();

        foreach ([
            $repository->findByFilter($this->deserialize(query: $query, filterClass: ApiAlertFilterDto::class)),
            $repository->findAllVisibleToOwner(
                owner: $this->getUser(UserFixtures::TOKEN_MANAGER_ID),
                filter: $this->deserialize(query: $query, filterClass: ApiAlertMyFilterDto::class),
            ),
        ] as $list) {
            self::assertSame(
                $expectedStates,
                array_map(static fn (AbstractApiAlert $alert): ApiAlertState => $alert->getState(), $list->getData()),
            );
        }
    }

    /**
     * @return iterable<string, array{query: array<string, mixed>, expectedStates: list<ApiAlertState>}>
     */
    public static function stateDataProvider(): iterable
    {
        yield 'every state' => [
            'query' => self::ORDER_BY_ID,
            'expectedStates' => ApiAlertState::cases(),
        ];
        foreach (ApiAlertState::cases() as $state) {
            yield 'state ' . $state->value => [
                'query' => ['states' => $state->value, ...self::ORDER_BY_ID],
                'expectedStates' => [$state],
            ];
        }
        yield 'open and confirmed by the owner' => [
            'query' => ['states' => 'open,ownerConfirmed', ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Open, ApiAlertState::OwnerConfirmed],
        ];
        yield 'disconnected by anyone' => [
            'query' => ['states' => 'autoDisconnected,disconnected', ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Disconnected, ApiAlertState::AutoDisconnected],
        ];
        yield 'open and resolved' => [
            'query' => ['states' => 'ok,open', ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Open, ApiAlertState::Ok],
        ];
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
     * @template T of AbstractApiAlertFilterDto
     *
     * @param array<string, mixed> $query
     * @param class-string<T> $filterClass
     *
     * @return T
     */
    private function deserialize(array $query, string $filterClass): AbstractApiAlertFilterDto
    {
        $filter = self::getContainer()->get(Serializer::class)->fromArray($query, $filterClass);
        self::assertInstanceOf($filterClass, $filter);

        return $filter;
    }

    private function getRepository(): ApiAlertRepository
    {
        return self::getContainer()->get(ApiAlertRepository::class);
    }
}
