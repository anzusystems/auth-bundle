<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Factory;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;

final readonly class McpOAuthGrantFactory
{
    /**
     * @param class-string<AbstractMcpOAuthGrant> $entityClass
     */
    public function __construct(
        private McpOAuthConfiguration $configuration,
        private McpOAuthRedirectUriChecker $redirectUriChecker,
        private string $entityClass,
    ) {
    }

    public function createFromCode(
        McpOAuthCodeDto $code,
        AnzuUser $user,
        string $selector,
        string $refreshTokenHash,
        ?string $accessTokenHash,
    ): AbstractMcpOAuthGrant {
        $now = AnzuApp::date();
        $expiresAt = $now->modify(sprintf('+%d seconds', $this->configuration->grantLifetime));

        return new $this->entityClass()
            ->setUser($user)
            ->setClientId($code->clientId)
            ->setClientName($code->clientName)
            ->setResource($code->resource)
            ->setReadTools($code->tools->readTools)
            ->setExplicitReadTools($code->tools->explicitReadTools)
            ->setWriteTools($code->tools->writeTools)
            ->setSelector($selector)
            ->setRefreshTokenHash($refreshTokenHash)
            ->setAccessTokenHash($accessTokenHash)
            ->setAccessTokenExpiresAt(null === $accessTokenHash ? null : $this->createAccessTokenExpiresAt($now))
            ->setRefreshTokenRotatedAt($now)
            ->setLastUsedAt($now)
            ->setRefreshTokenExpiresAt($this->createRefreshTokenExpiresAt(now: $now, grantExpiresAt: $expiresAt))
            ->setExpiresAt($expiresAt)
            ->setRedirectUriLoopback($this->redirectUriChecker->isLoopback($code->redirectUri))
        ;
    }

    public function createRefreshTokenExpiresAt(DateTimeImmutable $now, DateTimeImmutable $grantExpiresAt): DateTimeImmutable
    {
        return min($now->modify(sprintf('+%d seconds', $this->configuration->refreshTokenLifetime)), $grantExpiresAt);
    }

    public function createAccessTokenExpiresAt(DateTimeImmutable $now): DateTimeImmutable
    {
        return $now->modify(sprintf('+%d seconds', $this->configuration->accessTokenLifetime));
    }
}
