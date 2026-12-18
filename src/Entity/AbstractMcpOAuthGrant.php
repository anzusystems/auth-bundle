<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Entity;

use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\Contracts\Entity\Interfaces\IdentifiableInterface;
use AnzuSystems\Contracts\Entity\Interfaces\TimeTrackingInterface;
use AnzuSystems\Contracts\Entity\Interfaces\UserTrackingInterface;
use AnzuSystems\Contracts\Entity\Traits\IdentityIntTrait;
use AnzuSystems\Contracts\Entity\Traits\TimeTrackingTrait;
use AnzuSystems\Contracts\Entity\Traits\UserTrackingTrait;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use LogicException;

#[ORM\MappedSuperclass]
abstract class AbstractMcpOAuthGrant implements IdentifiableInterface, TimeTrackingInterface, UserTrackingInterface
{
    use IdentityIntTrait;
    use TimeTrackingTrait;
    use UserTrackingTrait;

    public const string ACCESS_TOKEN_PREFIX = 'anzu_mat_';
    public const string REFRESH_TOKEN_PREFIX = 'anzu_mrt_';
    public const int TOKEN_HASH_LENGTH = 64;
    public const int CLIENT_ID_MAX_LENGTH = 255;
    public const int CLIENT_NAME_MAX_LENGTH = 255;
    public const string SCOPE = 'mcp';

    #[ORM\ManyToOne(targetEntity: AnzuUser::class)]
    #[ORM\JoinColumn(nullable: false)]
    // @phpstan-ignore doctrine.associationType (as AbstractPersonalAccessToken: a new grant has no user until the factory sets it)
    protected ?AnzuUser $user = null;

    #[ORM\Column(type: Types::STRING, length: self::CLIENT_ID_MAX_LENGTH)]
    #[Serialize]
    protected string $clientId = '';

    #[ORM\Column(type: Types::STRING, length: self::CLIENT_NAME_MAX_LENGTH)]
    #[Serialize]
    protected string $clientName = '';

    #[ORM\Column(type: Types::STRING, length: 255)]
    protected string $resource = '';

    /**
     * @var list<string>|null
     */
    #[ORM\Column(type: Types::JSON, nullable: true)]
    #[Serialize]
    protected ?array $readTools = null;

    /**
     * @var list<string>
     */
    #[ORM\Column(type: Types::JSON)]
    #[Serialize]
    protected array $explicitReadTools = [];

    /**
     * @var list<string>
     */
    #[ORM\Column(type: Types::JSON)]
    #[Serialize]
    protected array $writeTools = [];

    #[ORM\Column(type: Types::STRING, length: self::TOKEN_HASH_LENGTH, unique: true, options: ['fixed' => true])]
    protected string $refreshTokenHash = '';

    #[ORM\Column(type: Types::STRING, length: self::TOKEN_HASH_LENGTH, unique: true, nullable: true, options: ['fixed' => true])]
    protected ?string $previousRefreshTokenHash = null;

    #[ORM\Column(type: Types::STRING, length: McpTokenUtil::SELECTOR_LENGTH, unique: true, nullable: true, options: ['fixed' => true])]
    protected ?string $selector = null;

    #[ORM\Column(type: Types::STRING, length: self::TOKEN_HASH_LENGTH, nullable: true, options: ['fixed' => true])]
    protected ?string $accessTokenHash = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?DateTimeImmutable $accessTokenExpiresAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    protected DateTimeImmutable $refreshTokenRotatedAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    protected DateTimeImmutable $refreshTokenExpiresAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    #[Serialize]
    protected DateTimeImmutable $expiresAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?DateTimeImmutable $revokedAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    #[Serialize]
    protected DateTimeImmutable $lastUsedAt;

    #[ORM\Column(type: Types::BOOLEAN, nullable: true)]
    protected ?bool $redirectUriLoopback = null;

    #[ORM\Version]
    #[ORM\Column(type: Types::INTEGER, options: ['default' => 1])]
    protected int $lockingVersion = 1;

    // @phpstan-ignore doctrine.finalConstructor (McpOAuthGrantFactory instantiates the configured class-string without arguments)
    final public function __construct()
    {
        $this->refreshTokenRotatedAt = AnzuApp::date();
        $this->refreshTokenExpiresAt = AnzuApp::date();
        $this->expiresAt = AnzuApp::date();
        $this->lastUsedAt = AnzuApp::date();
    }

    public function isActive(DateTimeImmutable $now): bool
    {
        return false === $this->isRevoked()
            && false === self::isExpiredAt(expiresAt: $this->expiresAt, refreshTokenExpiresAt: $this->refreshTokenExpiresAt, now: $now);
    }

    public static function isExpiredAt(DateTimeImmutable $expiresAt, DateTimeImmutable $refreshTokenExpiresAt, DateTimeImmutable $now): bool
    {
        return $expiresAt <= $now || $refreshTokenExpiresAt <= $now;
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt instanceof DateTimeImmutable;
    }

    public function getMcpConnection(): McpConnection
    {
        return new McpConnection(
            authMethod: McpAuthMethod::OAuth,
            id: (int) $this->getId(),
            clientId: $this->clientId,
            clientName: $this->clientName,
        );
    }

    public function getUser(): AnzuUser
    {
        if (null === $this->user) {
            throw new LogicException('MCP OAuth grant user is not set.');
        }

        return $this->user;
    }

    public function setUser(AnzuUser $user): static
    {
        $this->user = $user;

        return $this;
    }

    public function getClientId(): string
    {
        return $this->clientId;
    }

    public function setClientId(string $clientId): static
    {
        $this->clientId = $clientId;

        return $this;
    }

    public function getClientName(): string
    {
        return $this->clientName;
    }

    public function setClientName(string $clientName): static
    {
        $this->clientName = $clientName;

        return $this;
    }

    public function getResource(): string
    {
        return $this->resource;
    }

    public function setResource(string $resource): static
    {
        $this->resource = $resource;

        return $this;
    }

    /**
     * @return list<string>|null
     */
    public function getReadTools(): ?array
    {
        return $this->readTools;
    }

    /**
     * @param array<string>|null $readTools
     */
    public function setReadTools(?array $readTools): static
    {
        $this->readTools = is_array($readTools) ? array_values($readTools) : null;

        return $this;
    }

    /**
     * @return list<string>
     */
    public function getExplicitReadTools(): array
    {
        return $this->explicitReadTools;
    }

    /**
     * @param array<string> $explicitReadTools
     */
    public function setExplicitReadTools(array $explicitReadTools): static
    {
        $this->explicitReadTools = array_values($explicitReadTools);

        return $this;
    }

    /**
     * @return list<string>
     */
    public function getWriteTools(): array
    {
        return $this->writeTools;
    }

    /**
     * @param array<string> $writeTools
     */
    public function setWriteTools(array $writeTools): static
    {
        $this->writeTools = array_values($writeTools);

        return $this;
    }

    public function getRefreshTokenHash(): string
    {
        return $this->refreshTokenHash;
    }

    public function setRefreshTokenHash(string $refreshTokenHash): static
    {
        $this->refreshTokenHash = $refreshTokenHash;

        return $this;
    }

    public function getPreviousRefreshTokenHash(): ?string
    {
        return $this->previousRefreshTokenHash;
    }

    public function setPreviousRefreshTokenHash(?string $previousRefreshTokenHash): static
    {
        $this->previousRefreshTokenHash = $previousRefreshTokenHash;

        return $this;
    }

    public function getSelector(): ?string
    {
        return $this->selector;
    }

    public function setSelector(?string $selector): static
    {
        $this->selector = $selector;

        return $this;
    }

    public function getAccessTokenHash(): ?string
    {
        return $this->accessTokenHash;
    }

    public function setAccessTokenHash(?string $accessTokenHash): static
    {
        $this->accessTokenHash = $accessTokenHash;

        return $this;
    }

    public function getAccessTokenExpiresAt(): ?DateTimeImmutable
    {
        return $this->accessTokenExpiresAt;
    }

    public function setAccessTokenExpiresAt(?DateTimeImmutable $accessTokenExpiresAt): static
    {
        $this->accessTokenExpiresAt = $accessTokenExpiresAt;

        return $this;
    }

    public function getRefreshTokenRotatedAt(): DateTimeImmutable
    {
        return $this->refreshTokenRotatedAt;
    }

    public function setRefreshTokenRotatedAt(DateTimeImmutable $refreshTokenRotatedAt): static
    {
        $this->refreshTokenRotatedAt = $refreshTokenRotatedAt;

        return $this;
    }

    public function getRefreshTokenExpiresAt(): DateTimeImmutable
    {
        return $this->refreshTokenExpiresAt;
    }

    public function setRefreshTokenExpiresAt(DateTimeImmutable $refreshTokenExpiresAt): static
    {
        $this->refreshTokenExpiresAt = $refreshTokenExpiresAt;

        return $this;
    }

    public function getExpiresAt(): DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function setExpiresAt(DateTimeImmutable $expiresAt): static
    {
        $this->expiresAt = $expiresAt;

        return $this;
    }

    public function getRevokedAt(): ?DateTimeImmutable
    {
        return $this->revokedAt;
    }

    public function setRevokedAt(?DateTimeImmutable $revokedAt): static
    {
        $this->revokedAt = $revokedAt;

        return $this;
    }

    public function getLastUsedAt(): DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function setLastUsedAt(DateTimeImmutable $lastUsedAt): static
    {
        $this->lastUsedAt = $lastUsedAt;

        return $this;
    }

    public function getRedirectUriLoopback(): ?bool
    {
        return $this->redirectUriLoopback;
    }

    public function setRedirectUriLoopback(?bool $redirectUriLoopback): static
    {
        $this->redirectUriLoopback = $redirectUriLoopback;

        return $this;
    }

    public function getLockingVersion(): int
    {
        return $this->lockingVersion;
    }
}
