<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenCreateResult;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenToolsUpdateDto;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenToolsUpdateResult;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Random\RandomException;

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
     *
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
    ): PersonalAccessTokenCreateResult {
        if ($neverExpires && $expiresAt instanceof DateTimeImmutable) {
            throw new ValidationException()
                ->addFormattedError(self::FIELD_EXPIRES_AT, ValidationException::ERROR_FIELD_INVALID);
        }
        $selector = $this->tokenConfiguration->tokenFormat->is(McpTokenFormat::New) ? $this->tokenUtil->createSelector() : null;
        $plainToken = null === $selector
            ? $this->tokenUtil->createLegacyToken(McpTokenKind::PersonalAccessToken)
            : $this->tokenUtil->createToken(McpTokenKind::PersonalAccessToken, $selector);
        $personalAccessToken = new $this->entityClass();
        $personalAccessToken
            ->setUser($user)
            ->setName($name)
            ->setSelector($selector)
            ->setTokenHash($this->tokenUtil->createTokenHash($plainToken, (int) $user->getId()))
            ->setWriteTools($writeTools)
            ->setReadTools($readTools)
            ->setExplicitReadTools($explicitReadTools)
        ;
        if ($expiresAt instanceof DateTimeImmutable) {
            $personalAccessToken->setExpiresAt($expiresAt);
        }
        if ($neverExpires) {
            $personalAccessToken->setExpiresAt(null);
        }
        $this->validator->validate($personalAccessToken);
        $this->manager->create($personalAccessToken);
        $this->connectionEventFacade->recordCreated($personalAccessToken->getMcpConnection(), (int) $user->getId());

        return new PersonalAccessTokenCreateResult($plainToken->value, $personalAccessToken);
    }

    public function deleteByUser(AnzuUser $user): void
    {
        $personalAccessTokens = $this->repository->findByUser($user);
        foreach ($personalAccessTokens as $personalAccessToken) {
            $this->manager->delete($personalAccessToken, false);
        }
        $this->manager->flush();
    }

    public function revoke(AbstractPersonalAccessToken $personalAccessToken, ?AnzuUser $byUser = null): AbstractPersonalAccessToken
    {
        if ($this->revokeUnlessRevoked($personalAccessToken)) {
            $this->connectionEventFacade->recordRevoked(
                connection: $personalAccessToken->getMcpConnection(),
                userId: (int) $personalAccessToken->getUser()->getId(),
                byUserId: $byUser?->getId(),
            );
        }

        return $personalAccessToken;
    }

    public function revokeLeaked(AbstractPersonalAccessToken $personalAccessToken, McpTokenLeak $leak): AbstractPersonalAccessToken
    {
        if ($this->revokeUnlessRevoked($personalAccessToken)) {
            $this->connectionEventFacade->recordLeakRevoked(
                connection: $personalAccessToken->getMcpConnection(),
                userId: (int) $personalAccessToken->getUser()->getId(),
                leak: $leak,
            );
        }

        return $personalAccessToken;
    }

    public function revokeAutomatically(AbstractPersonalAccessToken $personalAccessToken, string $rule, int $alertId): AbstractPersonalAccessToken
    {
        if ($this->revokeUnlessRevoked($personalAccessToken)) {
            $this->connectionEventFacade->recordAutoRevoked(
                connection: $personalAccessToken->getMcpConnection(),
                userId: (int) $personalAccessToken->getUser()->getId(),
                rule: $rule,
                alertId: $alertId,
            );
        }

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

    private function revokeUnlessRevoked(AbstractPersonalAccessToken $personalAccessToken): bool
    {
        if ($personalAccessToken->isRevoked()) {
            return false;
        }
        $this->manager->revoke($personalAccessToken);

        return true;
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
