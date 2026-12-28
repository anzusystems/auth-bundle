<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\ApiAlert;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRuleFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleCountsDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleParamDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleUpdateDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertParamUnit;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleChange;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints\ApiAlertRuleUpdateValidValidator;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeParam;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestLeakRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\Contracts\AnzuApp;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

final class ApiAlertRuleFacadeTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    private const string UNKNOWN_CODE = 'TEST_UNKNOWN';

    public function testListRules(): void
    {
        $connection = $this->createPersonalAccessTokenConnection();
        $now = AnzuApp::date();
        $this->createAlert(connection: $connection, ownerConfirmedAt: $now);
        foreach ([ApiAlertResolution::Ok, ApiAlertResolution::Disconnected, ApiAlertResolution::AutoDisconnected] as $resolution) {
            $this->createAlert(connection: $connection, status: ApiAlertStatus::Resolved, resolution: $resolution, resolvedAt: $now);
        }
        $this->createAlert(
            connection: $connection,
            status: ApiAlertStatus::Resolved,
            resolution: ApiAlertResolution::Ok,
            lastSeenAt: $now->modify(sprintf('-%d days', AbstractApiAlert::RULE_COUNTS_DAYS + 1)),
            resolvedAt: $now->modify(sprintf('-%d days', AbstractApiAlert::RULE_COUNTS_DAYS + 1)),
        );

        $list = $this->getFacade()->listRules(ApiLogChannel::Mcp);

        self::assertSame(4, $list->getTotalCount());
        $rules = [];
        foreach ($list->getData() as $rule) {
            self::assertInstanceOf(ApiAlertRuleDto::class, $rule);
            $rules[$rule->rule] = $rule;
        }
        self::assertSame([TestCallVolumeRule::CODE, TestLeakRevocationRule::CODE, TestNewCountryRule::CODE, TestRevocationRule::CODE], array_keys($rules));
        $callRule = $rules[TestCallVolumeRule::CODE];
        self::assertEquals(
            [
                new ApiAlertRuleParamDto(
                    name: TestCallVolumeParam::MinCalls->value,
                    value: TestCallVolumeParam::MIN_CALLS,
                    default: TestCallVolumeParam::MIN_CALLS,
                    min: 1,
                    max: 1_000,
                    unit: ApiAlertParamUnit::Count,
                    greaterThan: null,
                ),
                new ApiAlertRuleParamDto(
                    name: TestCallVolumeParam::HighFromCalls->value,
                    value: TestCallVolumeParam::HIGH_FROM_CALLS,
                    default: TestCallVolumeParam::HIGH_FROM_CALLS,
                    min: 2,
                    max: 5_000,
                    unit: ApiAlertParamUnit::Count,
                    greaterThan: TestCallVolumeParam::MinCalls->value,
                ),
            ],
            $callRule->params,
        );
        self::assertTrue($callRule->editable);
        self::assertTrue($callRule->ownerNotifyEditable);
        self::assertTrue($callRule->autoDisconnectEditable);
        self::assertFalse($callRule->autoDisconnect);
        self::assertFalse($callRule->ownerNotifyDefault);
        self::assertEquals(new ApiAlertRuleCountsDto(alerts: 4, ok: 1, disconnected: 2, ownerConfirmed: 1), $callRule->counts);
        self::assertSame(AbstractApiAlert::RULE_COUNTS_DAYS, $callRule->counts->days);
        self::assertNull($callRule->lockingVersion);
        self::assertNull($callRule->modifiedAt);
        self::assertTrue($rules[TestNewCountryRule::CODE]->editable);
        self::assertFalse($rules[TestNewCountryRule::CODE]->ownerNotifyEditable);
        self::assertEquals(new ApiAlertRuleCountsDto(), $rules[TestNewCountryRule::CODE]->counts);
        $leakRule = $rules[TestLeakRevocationRule::CODE];
        self::assertTrue($leakRule->ownerNotify);
        self::assertTrue($leakRule->ownerNotifyEditable);
        self::assertTrue($leakRule->ownerNotifyDefault);
        $revocationRule = $rules[TestRevocationRule::CODE];
        self::assertFalse($revocationRule->editable);
        self::assertTrue($revocationRule->ownerNotify);
        self::assertFalse($revocationRule->ownerNotifyEditable);
        self::assertSame([], $revocationRule->params);
    }

    /**
     * @param array<string, int>|null $storedParams
     * @param array<string, int> $params
     * @param array<string, int>|null $expectedParams
     * @param list<ApiAlertRuleChange>|null $expectedChanges
     */
    #[DataProvider('updateDataProvider')]
    public function testUpdate(
        string $code,
        ?array $storedParams,
        array $params,
        bool $ownerNotify,
        bool $autoDisconnect,
        ?array $expectedParams,
        ?array $expectedChanges,
        bool $expectedOwnerNotifyDefault,
    ): void {
        $setting = is_array($storedParams) ? $this->createRuleSetting(rule: $code, params: $storedParams) : null;
        $dto = $this->createUpdateDto(
            params: $params,
            ownerNotify: $ownerNotify,
            autoDisconnect: $autoDisconnect,
            lockingVersion: $setting?->getLockingVersion(),
        );

        $rule = $this->getFacade()->update(channel: ApiLogChannel::Mcp, code: $code, dto: $dto, by: $this->getUser(UserFixtures::SUPER_ADMIN_ID));

        self::assertSame($ownerNotify, $rule->ownerNotify);
        self::assertSame($expectedOwnerNotifyDefault, $rule->ownerNotifyDefault);
        self::assertSame($autoDisconnect, $rule->autoDisconnect);
        $this->getEntityManager()->clear();
        $stored = $this->getSettingRepository()->findOneByChannelAndRule(ApiLogChannel::Mcp, $code);
        self::assertEquals($expectedParams, $stored?->getParams());
        self::assertSame(null === $expectedParams ? null : $autoDisconnect, $stored?->isAutoDisconnect());
        self::assertSame(null === $expectedParams ? null : $ownerNotify, $stored?->isOwnerNotify());
        $ruleChanges = $this->getAlertNotifier()->ruleChanges;
        if (null === $expectedChanges) {
            self::assertSame([], $ruleChanges);

            return;
        }
        self::assertEquals(
            [['rule' => $code, 'changes' => $expectedChanges, 'changedById' => UserFixtures::SUPER_ADMIN_ID]],
            $ruleChanges,
        );
    }

    /**
     * @return iterable<string, array{
     *     code: string,
     *     storedParams: array<string, int>|null,
     *     params: array<string, int>,
     *     ownerNotify: bool,
     *     autoDisconnect: bool,
     *     expectedParams: array<string, int>|null,
     *     expectedChanges: list<ApiAlertRuleChange>|null,
     *     expectedOwnerNotifyDefault: bool,
     * }>
     */
    public static function updateDataProvider(): iterable
    {
        $row = [
            'code' => TestCallVolumeRule::CODE,
            'storedParams' => null,
            'params' => [],
            'ownerNotify' => false,
            'autoDisconnect' => false,
            'expectedParams' => [],
            'expectedOwnerNotifyDefault' => false,
        ];

        yield 'changed threshold and owner warning' => [
            ...$row,
            'params' => [TestCallVolumeParam::MinCalls->value => 20],
            'ownerNotify' => true,
            'expectedParams' => [TestCallVolumeParam::MinCalls->value => 20],
            'expectedChanges' => [
                new ApiAlertRuleChange(name: TestCallVolumeParam::MinCalls->value, old: TestCallVolumeParam::MIN_CALLS, new: 20),
                new ApiAlertRuleChange(name: ApiAlertRuleConfig::CHANGE_OWNER_NOTIFY, old: false, new: true),
            ],
        ];
        yield 'back to the default with owner warning' => [
            ...$row,
            'storedParams' => [TestCallVolumeParam::MinCalls->value => 20],
            'params' => [TestCallVolumeParam::MinCalls->value => TestCallVolumeParam::MIN_CALLS],
            'ownerNotify' => true,
            'expectedChanges' => [
                new ApiAlertRuleChange(name: TestCallVolumeParam::MinCalls->value, old: 20, new: TestCallVolumeParam::MIN_CALLS),
                new ApiAlertRuleChange(name: ApiAlertRuleConfig::CHANGE_OWNER_NOTIFY, old: false, new: true),
            ],
        ];
        yield 'automatic disconnect of a stored setting' => [
            ...$row,
            'storedParams' => [],
            'autoDisconnect' => true,
            'expectedChanges' => [new ApiAlertRuleChange(name: ApiAlertRuleConfig::CHANGE_AUTO_DISCONNECT, old: false, new: true)],
        ];
        yield 'no change' => [
            ...$row,
            'params' => [TestCallVolumeParam::MinCalls->value => TestCallVolumeParam::MIN_CALLS],
            'expectedParams' => null,
            'expectedChanges' => null,
        ];
        yield 'owner warning on by default turned off' => [
            ...$row,
            'code' => TestLeakRevocationRule::CODE,
            'expectedChanges' => [new ApiAlertRuleChange(name: ApiAlertRuleConfig::CHANGE_OWNER_NOTIFY, old: true, new: false)],
            'expectedOwnerNotifyDefault' => true,
        ];
    }

    /**
     * @param array<array-key, mixed> $params
     * @param array<string, list<string>> $expectedErrors
     */
    #[DataProvider('refusedUpdateDataProvider')]
    public function testUpdateIsRefused(string $code, array $params, bool $autoDisconnect, array $expectedErrors): void
    {
        $dto = $this->createUpdateDto(params: $params, autoDisconnect: $autoDisconnect);

        try {
            $this->getFacade()->update(channel: ApiLogChannel::Mcp, code: $code, dto: $dto, by: $this->getUser(UserFixtures::SUPER_ADMIN_ID));
            self::fail('The update must be refused.');
        } catch (NotFoundHttpException) {
            self::assertSame([], $expectedErrors);
        } catch (ValidationException $exception) {
            self::assertSame($expectedErrors, $exception->getFormattedErrors());
        }
        self::assertNull($this->getSettingRepository()->findOneByChannelAndRule(ApiLogChannel::Mcp, $code));
    }

    /**
     * @return iterable<string, array{code: string, params: array<array-key, mixed>, autoDisconnect: bool, expectedErrors: array<string, list<string>>}>
     */
    public static function refusedUpdateDataProvider(): iterable
    {
        $row = ['code' => TestCallVolumeRule::CODE, 'params' => [], 'autoDisconnect' => false];
        $minCallsPath = sprintf(ApiAlertRuleUpdateValidValidator::PATH_PARAMS, TestCallVolumeParam::MinCalls->value);
        $highFromCallsPath = sprintf(ApiAlertRuleUpdateValidValidator::PATH_PARAMS, TestCallVolumeParam::HighFromCalls->value);

        yield 'unknown rule' => [...$row, 'code' => self::UNKNOWN_CODE, 'expectedErrors' => []];
        yield 'rule without settings' => [
            ...$row,
            'code' => TestRevocationRule::CODE,
            'expectedErrors' => [ApiAlertRuleUpdateValidValidator::PATH_RULE => [ApiAlertRuleUpdateValidValidator::ERROR_RULE_NOT_EDITABLE]],
        ];
        yield 'automatic disconnect that is not editable' => [
            ...$row,
            'code' => TestNewCountryRule::CODE,
            'autoDisconnect' => true,
            'expectedErrors' => [ApiAlertRuleConfig::CHANGE_AUTO_DISCONNECT => [ValidationException::ERROR_FIELD_INVALID]],
        ];
        yield 'unknown parameter' => [
            ...$row,
            'params' => ['foo' => 1],
            'expectedErrors' => [sprintf(ApiAlertRuleUpdateValidValidator::PATH_PARAMS, 'foo') => [ValidationException::ERROR_FIELD_INVALID]],
        ];
        yield 'value under the minimum' => [
            ...$row,
            'params' => [TestCallVolumeParam::MinCalls->value => 0],
            'expectedErrors' => [$minCallsPath => [ValidationException::ERROR_FIELD_RANGE_MIN]],
        ];
        yield 'value over the maximum' => [
            ...$row,
            'params' => [TestCallVolumeParam::MinCalls->value => 1_001],
            'expectedErrors' => [$minCallsPath => [ValidationException::ERROR_FIELD_RANGE_MAX]],
        ];
        yield 'value not greater than the lower parameter' => [
            ...$row,
            'params' => [TestCallVolumeParam::MinCalls->value => 10, TestCallVolumeParam::HighFromCalls->value => 10],
            'expectedErrors' => [$highFromCallsPath => [ValidationException::ERROR_FIELD_RANGE_MIN]],
        ];
    }

    public function testUpdateWithAnOldLockingVersionIsRefused(): void
    {
        $setting = $this->createRuleSetting();
        $dto = $this->createUpdateDto(params: [TestCallVolumeParam::MinCalls->value => 20], lockingVersion: (int) $setting->getLockingVersion() - 1);

        try {
            $this->getFacade()->update(channel: ApiLogChannel::Mcp, code: TestCallVolumeRule::CODE, dto: $dto, by: $this->getUser(UserFixtures::SUPER_ADMIN_ID));
            self::fail('The update must be refused.');
        } catch (ValidationException $exception) {
            self::assertSame(
                [ApiAlertFacade::FIELD_LOCKING_VERSION => [ApiAlertFacade::ERROR_ENTITY_CHANGED]],
                $exception->getFormattedErrors(),
            );
        }
    }

    /**
     * @param array<array-key, mixed> $params
     */
    private function createUpdateDto(array $params, bool $ownerNotify = false, bool $autoDisconnect = false, ?int $lockingVersion = null): ApiAlertRuleUpdateDto
    {
        $dto = new ApiAlertRuleUpdateDto();
        $dto->params = $params;
        $dto->ownerNotify = $ownerNotify;
        $dto->autoDisconnect = $autoDisconnect;
        $dto->lockingVersion = $lockingVersion;

        return $dto;
    }

    private function getFacade(): ApiAlertRuleFacade
    {
        return self::getContainer()->get(ApiAlertRuleFacade::class);
    }

    private function getSettingRepository(): ApiAlertRuleSettingRepository
    {
        return self::getContainer()->get(ApiAlertRuleSettingRepository::class);
    }
}
