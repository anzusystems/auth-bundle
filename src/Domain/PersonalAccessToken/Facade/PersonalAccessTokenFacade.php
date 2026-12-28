<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenCreateResult;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenToolsUpdateDto;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenToolsUpdateResult;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Exception\PersonalAccessTokenRefusedException;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\Enum\PersonalAccessTokenRefusalReason;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Random\RandomException;
use Throwable;

final readonly class PersonalAccessTokenFacade
{
    public const string LOG_MESSAGE_TOOLS_UPDATED = 'Personal access token tools updated.';

    private const string FIELD_REVOKED_AT = 'revokedAt';
    private const string FIELD_EXPIRES_AT = 'expiresAt';

    /**
     * @param class-string<AbstractPersonalAccessToken> $entityClass
     */
    public function __construct(
        private Validator $validator,
        private PersonalAccessTokenManager $manager,
        private PersonalAccessTokenRepository $repository,
        private PersonalAccessTokenToolResolver $toolResolver,
        private PersonalAccessTokenGrantableToolsValidator $grantableToolsValidator,
        private McpTokenUtil $tokenUtil,
        private McpTokenConfiguration $tokenConfiguration,
        private McpConnectionEventFacade $connectionEventFacade,
        private string $entityClass,
    ) {
    }

    /**
     * @param array<string> $writeTools
     * @param array<string>|null $readTools
     * @param array<string> $explicitReadTools
     * @param array<string> $allowedIps
     *
     * @throws PersonalAccessTokenRefusedException when the user already has $maxActive active tokens in the channel
     * @throws ValidationException
     * @throws RandomException
     */
    public function create(
        AnzuUser $user,
        string $name,
        ?DateTimeImmutable $expiresAt = null,
        bool $neverExpires = false,
        array $writeTools = [],
        ?array $readTools = null,
        array $explicitReadTools = [],
        ApiLogChannel $channel = ApiLogChannel::Mcp,
        array $allowedIps = [],
        ?int $maxActive = null,
    ): PersonalAccessTokenCreateResult {
        if ($neverExpires && $expiresAt instanceof DateTimeImmutable) {
            throw new ValidationException()
                ->addFormattedError(self::FIELD_EXPIRES_AT, ValidationException::ERROR_FIELD_INVALID);
        }
        $personalAccessToken = new $this->entityClass();
        $personalAccessToken
            ->setUser($user)
            ->setName(trim($name))
            ->setWriteTools($writeTools)
            ->setReadTools($readTools)
            ->setExplicitReadTools($explicitReadTools)
            ->setChannel($channel)
            ->setAllowedIps($allowedIps)
        ;
        if ($expiresAt instanceof DateTimeImmutable) {
            $personalAccessToken->setExpiresAt($expiresAt);
        }
        if ($neverExpires) {
            $personalAccessToken->setExpiresAt(null);
        }
        $plainToken = $this->issuePlainToken($personalAccessToken);
        $this->checkActiveLimit(user: $user, channel: $channel, maxActive: $maxActive);
        $this->manager->create($personalAccessToken);
        $this->connectionEventFacade->recordCreated($personalAccessToken);

        return new PersonalAccessTokenCreateResult($plainToken->value, $personalAccessToken);
    }

    /**
     * The old token keeps working for the grace days, at most until its own end. With 0 days it is revoked.
     *
     * @throws PersonalAccessTokenRefusedException
     * @throws ValidationException also when the old token has a tool that is no longer registered
     * @throws RandomException
     * @throws Throwable
     */
    public function regenerate(
        AbstractPersonalAccessToken $personalAccessToken,
        int $graceDays,
        AnzuUser $by,
        ?int $maxActive = null,
    ): PersonalAccessTokenCreateResult {
        if ($personalAccessToken->isRevoked() || $personalAccessToken->isReplaced()) {
            throw $this->createNotReplaceableException($personalAccessToken);
        }
        if (false === $personalAccessToken->isActive()) {
            $this->checkActiveLimit(user: $personalAccessToken->getUser(), channel: $personalAccessToken->getChannel(), maxActive: $maxActive);
        }
        $newPersonalAccessToken = $this->createReplacement($personalAccessToken);
        $plainToken = $this->issuePlainToken($newPersonalAccessToken);
        $this->storeReplacement(personalAccessToken: $personalAccessToken, newPersonalAccessToken: $newPersonalAccessToken, graceDays: $graceDays);
        $this->connectionEventFacade->recordCreated($newPersonalAccessToken);
        if ($personalAccessToken->isRevoked()) {
            $this->connectionEventFacade->recordRevoked($personalAccessToken, McpConnectionRevocationCause::createByUser($by));
        }

        return new PersonalAccessTokenCreateResult($plainToken->value, $newPersonalAccessToken);
    }

    public function deleteByUser(AnzuUser $user): void
    {
        $personalAccessTokens = $this->repository->findByUser($user);
        foreach ($personalAccessTokens as $personalAccessToken) {
            $this->manager->delete($personalAccessToken, false);
        }
        $this->manager->flush();
    }

    public function revoke(AbstractPersonalAccessToken $personalAccessToken, McpConnectionRevocationCause $cause): AbstractPersonalAccessToken
    {
        if ($personalAccessToken->isRevoked() || false === $this->manager->revoke($personalAccessToken)) {
            return $personalAccessToken;
        }
        $this->connectionEventFacade->recordRevoked($personalAccessToken, $cause);

        return $personalAccessToken;
    }

    /**
     * @throws ValidationException
     */
    public function updateTools(
        AbstractPersonalAccessToken $personalAccessToken,
        PersonalAccessTokenToolsUpdateDto $dto,
    ): PersonalAccessTokenToolsUpdateResult {
        $this->validateActive($personalAccessToken);
        $writeTools = $dto->writeTools;
        if (null === $writeTools) {
            throw new ValidationException()
                ->addFormattedError(PersonalAccessTokenGrantableToolsValidator::FIELD_WRITE_TOOLS, ValidationException::ERROR_FIELD_EMPTY);
        }
        $this->grantableToolsValidator->validate(
            readTools: $dto->readTools,
            explicitReadTools: $dto->explicitReadTools,
            writeTools: $writeTools,
            grantableToolNames: $this->toolResolver->resolveGrantableToolNamesForUser($personalAccessToken->getUser()),
        );

        // Validated on a copy: a refused selection left on the managed entity would be written by the next flush.
        $newPersonalAccessToken = clone $personalAccessToken;
        $newPersonalAccessToken
            ->setWriteTools($writeTools)
            ->setReadTools($dto->readTools)
            ->setExplicitReadTools($dto->explicitReadTools)
        ;
        $this->validator->validate($newPersonalAccessToken, $personalAccessToken);

        $previousReadTools = $personalAccessToken->getReadTools();
        $previousExplicitReadTools = $personalAccessToken->getExplicitReadTools();
        $previousWriteTools = $personalAccessToken->getWriteTools();

        return new PersonalAccessTokenToolsUpdateResult(
            personalAccessToken: $this->manager->updateTools($personalAccessToken, $newPersonalAccessToken),
            previousReadTools: $previousReadTools,
            previousExplicitReadTools: $previousExplicitReadTools,
            previousWriteTools: $previousWriteTools,
        );
    }

    /**
     * Duplicate addresses go away only after the validation, so an error keeps the index of the sent address.
     *
     * @throws ValidationException
     * @throws RandomException
     */
    private function issuePlainToken(AbstractPersonalAccessToken $personalAccessToken): McpPlainToken
    {
        $hasSelector = $this->tokenConfiguration->tokenFormat->is(McpTokenFormat::New)
            || $personalAccessToken->getChannel()->isNot(ApiLogChannel::Mcp);
        $selector = $hasSelector ? $this->tokenUtil->createSelector() : null;
        $plainToken = null === $selector
            ? $this->tokenUtil->createLegacyToken(McpTokenKind::PersonalAccessToken)
            : $this->tokenUtil->createToken(McpTokenKind::PersonalAccessToken, $selector);
        $personalAccessToken
            ->setSelector($selector)
            ->setTokenHash($this->tokenUtil->createTokenHash($plainToken, (int) $personalAccessToken->getUser()->getId()))
        ;
        $this->validator->validate($personalAccessToken);
        $personalAccessToken->setAllowedIps(array_unique($personalAccessToken->getAllowedIps()));

        return $plainToken;
    }

    private function createReplacement(AbstractPersonalAccessToken $personalAccessToken): AbstractPersonalAccessToken
    {
        $validityMonths = $personalAccessToken->getValidityMonths();
        $newPersonalAccessToken = new $this->entityClass();

        return $newPersonalAccessToken
            ->setUser($personalAccessToken->getUser())
            ->setName($personalAccessToken->getName())
            ->setChannel($personalAccessToken->getChannel())
            ->setAllowedIps($personalAccessToken->getAllowedIps())
            ->setWriteTools($personalAccessToken->getWriteTools())
            ->setReadTools($personalAccessToken->getReadTools())
            ->setExplicitReadTools($personalAccessToken->getExplicitReadTools())
            ->setExpiresAt(is_int($validityMonths) ? AnzuApp::date()->modify(sprintf('+%d months', $validityMonths)) : null)
        ;
    }

    /**
     * The old token goes first: of two concurrent requests the second one finds it replaced and stores no new token.
     *
     * @throws PersonalAccessTokenRefusedException
     * @throws Throwable
     */
    private function storeReplacement(
        AbstractPersonalAccessToken $personalAccessToken,
        AbstractPersonalAccessToken $newPersonalAccessToken,
        int $graceDays,
    ): void {
        $this->manager->beginTransaction();
        try {
            $isReplaced = $this->manager->replace(
                personalAccessToken: $personalAccessToken,
                expiresAt: $this->resolveGraceEnd($personalAccessToken->getExpiresAt(), $graceDays),
                revokedAt: 0 === $graceDays ? AnzuApp::date() : null,
            );
            if (false === $isReplaced) {
                throw $this->createNotReplaceableException($personalAccessToken);
            }
            $this->manager->create($newPersonalAccessToken);
        } catch (Throwable $exception) {
            $this->manager->rollback();

            throw $exception;
        }
        $this->manager->commit();
    }

    private function resolveGraceEnd(?DateTimeImmutable $expiresAt, int $graceDays): DateTimeImmutable
    {
        $graceEnd = AnzuApp::date()->modify(sprintf('+%d days', $graceDays));

        return null === $expiresAt ? $graceEnd : min($expiresAt, $graceEnd);
    }

    private function createNotReplaceableException(AbstractPersonalAccessToken $personalAccessToken): PersonalAccessTokenRefusedException
    {
        return new PersonalAccessTokenRefusedException(
            $personalAccessToken->isReplaced() ? PersonalAccessTokenRefusalReason::Replaced : PersonalAccessTokenRefusalReason::Revoked,
        );
    }

    /**
     * @throws PersonalAccessTokenRefusedException
     */
    private function checkActiveLimit(AnzuUser $user, ApiLogChannel $channel, ?int $maxActive): void
    {
        if (null === $maxActive) {
            return;
        }
        $activeCount = $this->repository->findByUser($user)
            ->filter(static fn (AbstractPersonalAccessToken $personalAccessToken): bool => $personalAccessToken->getChannel()->is($channel)
                && $personalAccessToken->isActive())
            ->count();
        if ($activeCount >= $maxActive) {
            throw new PersonalAccessTokenRefusedException(PersonalAccessTokenRefusalReason::ActiveLimit);
        }
    }

    /**
     * @throws ValidationException
     */
    private function validateActive(AbstractPersonalAccessToken $personalAccessToken): void
    {
        $exception = new ValidationException();
        if ($personalAccessToken->isRevoked()) {
            $exception->addFormattedError(self::FIELD_REVOKED_AT, ValidationException::ERROR_FIELD_INVALID);
        }
        if ($personalAccessToken->isExpired()) {
            $exception->addFormattedError(self::FIELD_EXPIRES_AT, ValidationException::ERROR_FIELD_INVALID);
        }
        if (false === empty($exception->getFormattedErrors())) {
            throw $exception;
        }
    }
}
