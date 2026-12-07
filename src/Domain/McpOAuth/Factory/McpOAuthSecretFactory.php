<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Factory;

use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use Random\RandomException;

final readonly class McpOAuthSecretFactory
{
    public const int REQUEST_ID_BYTES = 16;
    public const int SECRET_BYTES = 32;
    public const string REQUEST_ID_REQUIREMENT = '[0-9a-f]{' . (self::REQUEST_ID_BYTES * 2) . '}';
    public const string SECRET_REQUIREMENT = '[0-9a-f]{' . (self::SECRET_BYTES * 2) . '}';

    /**
     * @throws RandomException
     */
    public function createRequestId(): string
    {
        return random_bytes(self::REQUEST_ID_BYTES) |> bin2hex(...);
    }

    /**
     * @throws RandomException
     */
    public function createBrowserBinding(): string
    {
        return $this->createSecret();
    }

    /**
     * @throws RandomException
     */
    public function createApproval(): string
    {
        return $this->createSecret();
    }

    /**
     * @throws RandomException
     */
    public function createCode(): string
    {
        return $this->createSecret();
    }

    /**
     * @throws RandomException
     */
    public function createAccessToken(): string
    {
        return AbstractMcpOAuthGrant::ACCESS_TOKEN_PREFIX . $this->createSecret();
    }

    /**
     * @throws RandomException
     */
    public function createRefreshToken(): string
    {
        return AbstractMcpOAuthGrant::REFRESH_TOKEN_PREFIX . $this->createSecret();
    }

    /**
     * @throws RandomException
     */
    private function createSecret(): string
    {
        return random_bytes(self::SECRET_BYTES) |> bin2hex(...);
    }
}
