<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertOrder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\AbstractApiAlertFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\ApiAlertFilterDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Filter\ApiAlertMyFilterDto;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\SerializerBundle\Exception\DeserializationException;
use AnzuSystems\SerializerBundle\Serializer;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Validator\Validator\ValidatorInterface;

final class ApiAlertFilterDtoTest extends AbstractKernelTestCase
{
    private const string FROM = '2026-12-01T10:00:00.000000Z';
    private const string TO = '2026-12-02T10:00:00.000000Z';

    public function testFilterWithoutParametersHasTheDefaults(): void
    {
        $filter = $this->deserialize(query: [], filterClass: ApiAlertFilterDto::class);

        self::assertSame([], $filter->states);
        self::assertSame([], $filter->severities);
        self::assertNull($filter->rule);
        self::assertNull($filter->credentialName);
        self::assertNull($filter->channel);
        self::assertNull($filter->credentialType);
        self::assertNull($filter->userId);
        self::assertNull($filter->lastSeenAtFrom);
        self::assertNull($filter->lastSeenAtTo);
        self::assertSame(ApiAlertFilterDto::LIMIT_DEFAULT, $filter->limit);
        self::assertSame(0, $filter->offset);
        self::assertSame([ApiAlertOrder::LastSeenAt->value => 'desc'], $filter->order);
        self::assertCount(0, $this->getValidator()->validate($filter));
    }

    public function testFilterOfTheOwnerWithoutParametersHasTheDefaults(): void
    {
        $filter = $this->deserialize(query: [], filterClass: ApiAlertMyFilterDto::class);

        self::assertSame([], $filter->states);
        self::assertCount(0, $this->getValidator()->validate($filter));
    }

    public function testFilterReadsTheQuery(): void
    {
        $filter = $this->deserialize(
            query: [
                'states' => 'open,ownerConfirmed',
                'severities' => ApiAlertSeverity::High->value,
                'rule' => TestCallVolumeRule::CODE,
                'credentialName' => 'Client A',
                'channel' => ApiLogChannel::Mcp->value,
                'credentialType' => McpAuthMethod::PersonalAccessToken->value,
                'userId' => '3',
                'lastSeenAtFrom' => self::FROM,
                'lastSeenAtTo' => self::TO,
                'limit' => '5',
                'offset' => '10',
                'order' => [
                    ApiAlertOrder::Severity->value => 'DESC',
                    ApiAlertOrder::Id->value => 'asc',
                ],
            ],
            filterClass: ApiAlertFilterDto::class,
        );

        self::assertSame([ApiAlertState::Open, ApiAlertState::OwnerConfirmed], $filter->states);
        self::assertSame([ApiAlertSeverity::High], $filter->severities);
        self::assertSame(TestCallVolumeRule::CODE, $filter->rule);
        self::assertSame('Client A', $filter->credentialName);
        self::assertSame(ApiLogChannel::Mcp, $filter->channel);
        self::assertSame(McpAuthMethod::PersonalAccessToken, $filter->credentialType);
        self::assertSame(3, $filter->userId);
        self::assertEquals(new DateTimeImmutable(self::FROM), $filter->lastSeenAtFrom);
        self::assertEquals(new DateTimeImmutable(self::TO), $filter->lastSeenAtTo);
        self::assertSame(5, $filter->limit);
        self::assertSame(10, $filter->offset);
        self::assertSame([ApiAlertOrder::Severity->value => 'DESC', ApiAlertOrder::Id->value => 'asc'], $filter->order);
        self::assertCount(0, $this->getValidator()->validate($filter));
    }

    public function testFilterOfTheOwnerReadsTheStates(): void
    {
        $filter = $this->deserialize(query: ['states' => 'ok,autoDisconnected'], filterClass: ApiAlertMyFilterDto::class);

        self::assertSame([ApiAlertState::Ok, ApiAlertState::AutoDisconnected], $filter->states);
    }

    /**
     * @param class-string<AbstractApiAlertFilterDto> $filterClass
     * @param array<string, mixed> $query
     */
    #[DataProvider('unknownParametersDataProvider')]
    public function testUnknownParametersAreIgnored(string $filterClass, array $query): void
    {
        $filter = $this->deserialize(query: $query, filterClass: $filterClass);

        self::assertEquals(new $filterClass(), $filter);
        self::assertCount(0, $this->getValidator()->validate($filter));
    }

    /**
     * @return iterable<string, array{filterClass: class-string<AbstractApiAlertFilterDto>, query: array<string, mixed>}>
     */
    public static function unknownParametersDataProvider(): iterable
    {
        yield 'removed status filter' => [
            'filterClass' => ApiAlertFilterDto::class,
            'query' => ['status' => 'closed'],
        ];
        yield 'removed owner confirmation filter' => [
            'filterClass' => ApiAlertFilterDto::class,
            'query' => ['ownerConfirmed' => 'true'],
        ];
        yield 'removed state filter' => [
            'filterClass' => ApiAlertFilterDto::class,
            'query' => ['state' => 'closed', 'note' => 'example'],
        ];
        yield 'user instead of userId' => [
            'filterClass' => ApiAlertFilterDto::class,
            'query' => ['user' => '3'],
        ];
        yield 'filter of the owner with another filter' => [
            'filterClass' => ApiAlertMyFilterDto::class,
            'query' => ['status' => ApiAlertState::Open->value, 'severities' => 'nonsense'],
        ];
        yield 'filter of the owner with order and limit' => [
            'filterClass' => ApiAlertMyFilterDto::class,
            'query' => ['order' => ['note' => 'sideways'], 'limit' => '1000', 'state' => 'closed'],
        ];
    }

    /**
     * @param class-string<AbstractApiAlertFilterDto> $filterClass
     * @param array<string, string> $query
     */
    #[DataProvider('invalidQueryValueDataProvider')]
    public function testInvalidQueryValueFailsTheDeserialization(string $filterClass, array $query): void
    {
        $this->expectException(DeserializationException::class);

        $this->deserialize(query: $query, filterClass: $filterClass);
    }

    /**
     * @return iterable<string, array{filterClass: class-string<AbstractApiAlertFilterDto>, query: array<string, string>}>
     */
    public static function invalidQueryValueDataProvider(): iterable
    {
        yield 'unknown state' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['states' => 'closed']];
        yield 'unknown state in a list' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['states' => 'open,closed']];
        yield 'empty state in a list' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['states' => 'open,']];
        yield 'status as a state' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['states' => 'resolved']];
        yield 'unknown severity' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['severities' => 'high,critical']];
        yield 'unknown channel' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['channel' => 'nonsense']];
        yield 'unknown credential type' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['credentialType' => 'oauthGrant']];
        yield 'last seen from that is no date' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['lastSeenAtFrom' => 'yesterday-ish']];
        yield 'last seen to that is no date' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['lastSeenAtTo' => 'yesterday-ish']];
        yield 'limit that is no number' => ['filterClass' => ApiAlertFilterDto::class, 'query' => ['limit' => 'many']];
        yield 'unknown state of the owner' => ['filterClass' => ApiAlertMyFilterDto::class, 'query' => ['states' => 'closed']];
    }

    /**
     * @param array<string, mixed> $query
     * @param array<string, string> $expectedViolations
     */
    #[DataProvider('validationDataProvider')]
    public function testValidation(array $query, array $expectedViolations): void
    {
        $violations = $this->getValidator()->validate($this->deserialize(query: $query, filterClass: ApiAlertFilterDto::class));

        $actualViolations = [];
        foreach ($violations as $violation) {
            $actualViolations[$violation->getPropertyPath()] = (string) $violation->getMessage();
        }
        self::assertSame($expectedViolations, $actualViolations);
    }

    /**
     * @return iterable<string, array{query: array<string, mixed>, expectedViolations: array<string, string>}>
     */
    public static function validationDataProvider(): iterable
    {
        yield 'lowest limit' => ['query' => ['limit' => (string) ApiAlertFilterDto::LIMIT_MIN], 'expectedViolations' => []];
        yield 'highest limit' => ['query' => ['limit' => (string) ApiAlertFilterDto::LIMIT_MAX], 'expectedViolations' => []];
        yield 'limit 0' => ['query' => ['limit' => '0'], 'expectedViolations' => ['limit' => ValidationException::ERROR_FIELD_INVALID]];
        yield 'limit 101' => ['query' => ['limit' => '101'], 'expectedViolations' => ['limit' => ValidationException::ERROR_FIELD_INVALID]];
        yield 'offset 0' => ['query' => ['offset' => '0'], 'expectedViolations' => []];
        yield 'negative offset' => ['query' => ['offset' => '-1'], 'expectedViolations' => ['offset' => ValidationException::ERROR_FIELD_RANGE_MIN]];
        yield 'every order field' => [
            'query' => ['order' => ['lastSeenAt' => 'asc', 'severity' => 'desc', 'id' => 'asc']],
            'expectedViolations' => [],
        ];
        yield 'order direction in another case' => [
            'query' => ['order' => ['severity' => 'DESC', 'id' => 'Asc']],
            'expectedViolations' => [],
        ];
        yield 'unknown order field' => [
            'query' => ['order' => ['note' => 'asc']],
            'expectedViolations' => ['order' => ValidationException::ERROR_FIELD_INVALID],
        ];
        yield 'order by the stored severity order' => [
            'query' => ['order' => ['severityOrder' => 'desc']],
            'expectedViolations' => ['order' => ValidationException::ERROR_FIELD_INVALID],
        ];
        yield 'unknown order direction' => [
            'query' => ['order' => ['severity' => 'sideways']],
            'expectedViolations' => ['order' => ValidationException::ERROR_FIELD_INVALID],
        ];
        yield 'unknown field next to a known one' => [
            'query' => ['order' => ['id' => 'asc', 'note' => 'asc']],
            'expectedViolations' => ['order' => ValidationException::ERROR_FIELD_INVALID],
        ];
        yield 'order without a field' => [
            'query' => ['order' => ['asc']],
            'expectedViolations' => ['order' => ValidationException::ERROR_FIELD_INVALID],
        ];
        yield 'order direction that is a list' => [
            'query' => ['order' => ['id' => ['asc']]],
            'expectedViolations' => ['order' => ValidationException::ERROR_FIELD_INVALID],
        ];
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

    private function getValidator(): ValidatorInterface
    {
        return self::getContainer()->get(ValidatorInterface::class);
    }
}
