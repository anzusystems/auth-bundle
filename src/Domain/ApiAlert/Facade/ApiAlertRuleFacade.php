<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Facade;

use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Dispatcher\ApiAlertEventDispatcher;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleDtoFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertRuleSettingManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertRuleUpdate;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleCountsDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject\ApiAlertRuleUpdateDto;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Rule\ApiAlertRuleConfig;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleConfigProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\AuthBundle\Event\ApiAlertRuleSettingChangedEvent;
use AnzuSystems\CommonBundle\ApiFilter\ApiResponseList;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use Doctrine\Common\Collections\Collection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\OptimisticLockException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Checks no permissions: the host application decides who may call it and passes the acting user.
 */
final readonly class ApiAlertRuleFacade
{
    public function __construct(
        private ApiAlertRuleProvider $ruleProvider,
        private ApiAlertRuleConfigProvider $ruleConfigProvider,
        private ApiAlertRuleConfigFactory $ruleConfigFactory,
        private ApiAlertRuleDtoFactory $ruleDtoFactory,
        private ApiAlertRuleSettingRepository $settingRepository,
        private ApiAlertRuleSettingManager $settingManager,
        private ApiAlertRepository $alertRepository,
        private ApiAlertEventDispatcher $eventDispatcher,
        private Validator $validator,
    ) {
    }

    public function listRules(ApiLogChannel $channel): ApiResponseList
    {
        $rules = $this->ruleProvider->provideRules($channel);
        $settings = $this->settingRepository->findAllByChannel($channel);
        $configs = $this->ruleConfigFactory->createAll(rules: $rules, settings: $settings);
        $counts = $this->findRuleCounts($channel);
        $dtos = array_map(
            fn (ApiAlertRuleInterface $rule): ApiAlertRuleDto => $this->ruleDtoFactory->create(
                channel: $channel,
                rule: $rule,
                config: $configs[$rule::getCode()],
                setting: $this->findSetting(settings: $settings, code: $rule::getCode()),
                counts: $counts->get($rule::getCode()) ?? new ApiAlertRuleCountsDto(),
            ),
            $rules,
        );

        return new ApiResponseList()
            ->setTotalCount(count($dtos))
            ->setData($dtos)
        ;
    }

    /**
     * @throws NotFoundHttpException for a rule the channel does not have
     * @throws ValidationException
     */
    public function update(ApiLogChannel $channel, string $code, ApiAlertRuleUpdateDto $dto, AnzuUser $by): ApiAlertRuleDto
    {
        $rule = $this->ruleProvider->provideRule($channel, $code) ?? throw new NotFoundHttpException();
        $this->validator->validate(new ApiAlertRuleUpdate(rule: $rule, update: $dto));
        $setting = $this->settingRepository->findOneByChannelAndRule($channel, $code);
        $oldConfig = $this->ruleConfigProvider->provideConfig(channel: $channel, rule: $rule);
        $newConfig = $this->ruleConfigFactory->create(
            rule: $rule,
            params: $dto->params,
            ownerNotify: $dto->ownerNotify,
            autoDisconnect: $dto->autoDisconnect,
        );
        $changes = $oldConfig->listChanges($newConfig);
        if (empty($changes)) {
            return $this->createRuleDto(channel: $channel, rule: $rule, config: $oldConfig, setting: $setting);
        }
        $setting = $this->store(channel: $channel, rule: $rule, setting: $setting, config: $newConfig, lockingVersion: $dto->lockingVersion);
        $this->eventDispatcher->dispatch(new ApiAlertRuleSettingChangedEvent(setting: $setting, changes: $changes, changedBy: $by));

        return $this->createRuleDto(channel: $channel, rule: $rule, config: $newConfig, setting: $setting);
    }

    /**
     * @throws ValidationException
     */
    private function store(
        ApiLogChannel $channel,
        ApiAlertRuleInterface $rule,
        ?AbstractApiAlertRuleSetting $setting,
        ApiAlertRuleConfig $config,
        ?int $lockingVersion,
    ): AbstractApiAlertRuleSetting {
        $params = $this->collectChangedParams(rule: $rule, config: $config);
        if (null === $setting) {
            return $this->createSetting(channel: $channel, rule: $rule, config: $config, params: $params, lockingVersion: $lockingVersion);
        }
        if (null === $lockingVersion) {
            throw $this->createEntityChangedException();
        }
        try {
            $this->settingManager->getEntityManager()->lock($setting, LockMode::OPTIMISTIC, $lockingVersion);
        } catch (OptimisticLockException) {
            throw $this->createEntityChangedException();
        }

        return $this->settingManager->update(
            setting: $setting,
            params: $params,
            ownerNotify: $config->ownerNotify,
            autoDisconnect: $config->autoDisconnect,
        );
    }

    /**
     * @param array<string, int> $params
     *
     * @throws ValidationException
     */
    private function createSetting(
        ApiLogChannel $channel,
        ApiAlertRuleInterface $rule,
        ApiAlertRuleConfig $config,
        array $params,
        ?int $lockingVersion,
    ): AbstractApiAlertRuleSetting {
        if (null !== $lockingVersion) {
            throw $this->createEntityChangedException();
        }
        try {
            return $this->settingManager->create(
                channel: $channel,
                rule: $rule::getCode(),
                params: $params,
                ownerNotify: $config->ownerNotify,
                autoDisconnect: $config->autoDisconnect,
            );
        } catch (UniqueConstraintViolationException) {
            throw $this->createEntityChangedException();
        }
    }

    /**
     * @return array<string, int>
     */
    private function collectChangedParams(ApiAlertRuleInterface $rule, ApiAlertRuleConfig $config): array
    {
        $params = [];
        foreach ($rule->getDefinition()->params as $definition) {
            $value = $config->getParam($definition->name);
            if ($value !== $definition->default) {
                $params[$definition->name] = $value;
            }
        }

        return $params;
    }

    private function createRuleDto(
        ApiLogChannel $channel,
        ApiAlertRuleInterface $rule,
        ApiAlertRuleConfig $config,
        ?AbstractApiAlertRuleSetting $setting,
    ): ApiAlertRuleDto {
        return $this->ruleDtoFactory->create(
            channel: $channel,
            rule: $rule,
            config: $config,
            setting: $setting,
            counts: $this->findRuleCounts($channel)->get($rule::getCode()) ?? new ApiAlertRuleCountsDto(),
        );
    }

    /**
     * @return Collection<string, ApiAlertRuleCountsDto>
     */
    private function findRuleCounts(ApiLogChannel $channel): Collection
    {
        return $this->alertRepository->findRuleCountsSince(
            channel: $channel,
            since: AnzuApp::date()->modify(sprintf('-%d days', AbstractApiAlert::RULE_COUNTS_DAYS)),
        );
    }

    /**
     * @param Collection<int, AbstractApiAlertRuleSetting> $settings
     */
    private function findSetting(Collection $settings, string $code): ?AbstractApiAlertRuleSetting
    {
        return $settings->findFirst(
            static fn (int $key, AbstractApiAlertRuleSetting $setting): bool => StringHelper::isSame($setting->getRule(), $code),
        );
    }

    private function createEntityChangedException(): ValidationException
    {
        return new ValidationException()->addFormattedError(ApiAlertFacade::FIELD_LOCKING_VERSION, ApiAlertFacade::ERROR_ENTITY_CHANGED);
    }
}
