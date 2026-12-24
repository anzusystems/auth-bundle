<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertOrder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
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
use AnzuSystems\CommonBundle\Helper\CollectionHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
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
    private const array ORDER_BY_ID = [
        'order' => [
            ApiAlertOrder::Id->value => 'asc',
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
        yield 'severities' => [
            'query' => ['severities' => implode(',', [ApiAlertSeverity::High->value, ApiAlertSeverity::Low->value]), ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_SECOND, self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'rule' => [
            'query' => ['rule' => TestCallVolumeRule::CODE, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_FOURTH],
        ];
        yield 'credential type' => [
            'query' => ['credentialType' => McpAuthMethod::OAuth->value, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD],
        ];
        yield 'credential name' => [
            'query' => ['credentialName' => self::BETA_NAME, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD],
        ];
        yield 'user' => [
            'query' => ['userId' => (string) UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID, ...self::ORDER_BY_ID],
            'expectedAlerts' => [self::ALERT_THIRD, self::ALERT_FOURTH],
        ];
        yield 'last seen range' => [
            'query' => [
                'lastSeenAtFrom' => new DateTimeImmutable('-3 days')->format(self::SERIALIZER_DATE_FORMAT),
                'lastSeenAtTo' => new DateTimeImmutable('+1 minute')->format(self::SERIALIZER_DATE_FORMAT),
                ...self::ORDER_BY_ID,
            ],
            'expectedAlerts' => [self::ALERT_FIRST, self::ALERT_SECOND],
        ];
        yield 'severity, high first' => [
            'query' => ['order' => [ApiAlertOrder::Severity->value => 'desc', ApiAlertOrder::Id->value => 'asc']],
            'expectedAlerts' => [self::ALERT_THIRD, self::ALERT_FOURTH, self::ALERT_FIRST, self::ALERT_SECOND],
        ];
    }

    public function testFindAllVisibleToOwner(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $otherConnection = $this->createPersonalAccessTokenConnection(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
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
        foreach (ApiAlertState::cases() as $state) {
            yield 'state ' . $state->value => [
                'query' => ['states' => $state->value, ...self::ORDER_BY_ID],
                'expectedStates' => [$state],
            ];
        }

        yield 'open and resolved' => [
            'query' => ['states' => implode(',', [ApiAlertState::Ok->value, ApiAlertState::Open->value]), ...self::ORDER_BY_ID],
            'expectedStates' => [ApiAlertState::Open, ApiAlertState::Ok],
        ];
    }

    /**
     * @return array<string, int>
     */
    private function createListedAlerts(): array
    {
        $first = $this->createPersonalAccessTokenConnection();
        $third = $this->createGrant(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID)->getMcpConnection();
        $fourth = $this->createPersonalAccessTokenConnection(UserFixtures::READ_TOOLS_TOKEN_MANAGER_ID);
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
        $connection = $this->createPersonalAccessTokenConnection();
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

    private function getRepository(): ApiAlertRepository
    {
        return self::getContainer()->get(ApiAlertRepository::class);
    }
}
