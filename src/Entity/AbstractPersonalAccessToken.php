<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Entity;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\Constraints\PersonalAccessTokenTools;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnection;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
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
use AnzuSystems\SerializerBundle\Handler\Handlers\EntityIdHandler;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use LogicException;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\Validator\Constraints as Assert;

#[ORM\MappedSuperclass]
abstract class AbstractPersonalAccessToken implements IdentifiableInterface, TimeTrackingInterface, UserTrackingInterface
{
    use IdentityIntTrait;
    use TimeTrackingTrait;
    use UserTrackingTrait;

    public const string TOKEN_PREFIX = 'anzu_pat_';
    public const int TOKEN_HASH_LENGTH = 64;
    public const string DEFAULT_EXPIRES_AT_DATE = '+2 months';
    public const string MAX_EXPIRES_AT_DATE = '+1 year';
    public const int ALLOWED_IPS_MAX = 20;

    private const float DAYS_PER_MONTH = 30.437_5;

    #[ORM\ManyToOne(targetEntity: AnzuUser::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    #[Serialize(handler: EntityIdHandler::class)]
    #[Assert\NotNull(message: ValidationException::ERROR_FIELD_EMPTY)]
    // @phpstan-ignore doctrine.associationType (a new token has no user until it is set; NotNull rejects persisting it without one)
    protected ?AnzuUser $user = null;

    #[ORM\Column(type: Types::STRING, length: 255, options: ['default' => ''])]
    #[Serialize]
    #[Assert\NotBlank(message: ValidationException::ERROR_FIELD_EMPTY)]
    #[Assert\Length(max: 255, maxMessage: ValidationException::ERROR_FIELD_LENGTH_MAX)]
    protected string $name = '';

    #[ORM\Column(type: Types::STRING, length: self::TOKEN_HASH_LENGTH, unique: true)]
    protected string $tokenHash = '';

    #[ORM\Column(type: Types::STRING, length: McpTokenUtil::SELECTOR_LENGTH, unique: true, nullable: true, options: ['fixed' => true])]
    protected ?string $selector = null;

    /**
     * Nullable so that the previous release can still create tokens during a deploy or after a rollback.
     *
     * @var list<string>|null
     */
    #[ORM\Column(type: Types::JSON, nullable: true)]
    #[Assert\Unique(message: ValidationException::ERROR_FIELD_UNIQUE)]
    #[PersonalAccessTokenTools(writeTools: true)]
    protected ?array $writeTools = null;

    /**
     * @var list<string>|null
     */
    #[ORM\Column(type: Types::JSON, nullable: true)]
    #[Serialize]
    #[Assert\Unique(message: ValidationException::ERROR_FIELD_UNIQUE)]
    #[PersonalAccessTokenTools]
    protected ?array $readTools = null;

    /**
     * Nullable for the same reason as writeTools.
     *
     * @var list<string>|null
     */
    #[ORM\Column(type: Types::JSON, nullable: true)]
    #[Assert\Unique(message: ValidationException::ERROR_FIELD_UNIQUE)]
    #[PersonalAccessTokenTools(explicitTools: true)]
    protected ?array $explicitReadTools = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    #[Serialize]
    #[Assert\GreaterThan(value: 'now', message: ValidationException::ERROR_FIELD_RANGE_MIN)]
    #[Assert\LessThanOrEqual(value: self::MAX_EXPIRES_AT_DATE, message: ValidationException::ERROR_FIELD_RANGE_MAX)]
    protected ?DateTimeImmutable $expiresAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    #[Serialize]
    protected ?DateTimeImmutable $revokedAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    #[Serialize]
    protected ?DateTimeImmutable $lastUsedAt = null;

    #[ORM\Column(enumType: ApiLogChannel::class, options: ['default' => ApiLogChannel::Mcp->value])]
    protected ApiLogChannel $channel = ApiLogChannel::Mcp;

    /**
     * @var list<string>|null
     */
    #[ORM\Column(type: Types::JSON, nullable: true)]
    #[Assert\Count(max: self::ALLOWED_IPS_MAX, maxMessage: ValidationException::ERROR_FIELD_RANGE_MAX)]
    #[Assert\All([
        new Assert\NotBlank(message: ValidationException::ERROR_FIELD_INVALID),
        new Assert\AtLeastOneOf(
            constraints: [new Assert\Ip(version: Assert\Ip::ALL), new Assert\Cidr()],
            message: ValidationException::ERROR_FIELD_INVALID,
            includeInternalMessages: false,
        ),
    ])]
    protected ?array $allowedIps = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?DateTimeImmutable $replacedAt = null;

    // @phpstan-ignore doctrine.finalConstructor (PersonalAccessTokenFacade instantiates the configured class-string without arguments)
    final public function __construct()
    {
        $this->expiresAt = AnzuApp::date(self::DEFAULT_EXPIRES_AT_DATE);
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt instanceof DateTimeImmutable;
    }

    public function isExpired(): bool
    {
        return self::isExpiredAt(expiresAt: $this->expiresAt, now: AnzuApp::date());
    }

    public static function isExpiredAt(?DateTimeImmutable $expiresAt, DateTimeImmutable $now): bool
    {
        return $expiresAt instanceof DateTimeImmutable && $expiresAt <= $now;
    }

    public function isReplaced(): bool
    {
        return $this->replacedAt instanceof DateTimeImmutable;
    }

    public function isActive(): bool
    {
        return false === $this->isRevoked() && false === $this->isExpired() && false === $this->isReplaced();
    }

    public function isIpAllowed(?string $ip): bool
    {
        $allowedIps = $this->getAllowedIps();
        if (empty($allowedIps)) {
            return true;
        }

        return is_string($ip) && IpUtils::checkIp($ip, $allowedIps);
    }

    /**
     * @return int|null null for a token that never expires
     */
    public function getValidityMonths(): ?int
    {
        if (null === $this->expiresAt) {
            return null;
        }
        $days = (int) $this->getCreatedAt()->diff($this->expiresAt)->days;

        return max(1, (int) round($days / self::DAYS_PER_MONTH));
    }

    public function getMcpConnection(): McpConnection
    {
        return new McpConnection(
            authMethod: McpAuthMethod::PersonalAccessToken,
            id: (int) $this->getId(),
            clientId: null,
            clientName: $this->name,
            channel: $this->channel,
        );
    }

    public function getUser(): AnzuUser
    {
        if (null === $this->user) {
            throw new LogicException('Personal access token user is not set.');
        }

        return $this->user;
    }

    public function setUser(AnzuUser $user): static
    {
        $this->user = $user;

        return $this;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function setName(string $name): static
    {
        $this->name = $name;

        return $this;
    }

    public function getTokenHash(): string
    {
        return $this->tokenHash;
    }

    public function setTokenHash(string $tokenHash): static
    {
        $this->tokenHash = $tokenHash;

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

    /**
     * @return list<string>
     */
    #[Serialize]
    public function getWriteTools(): array
    {
        return $this->writeTools ?? [];
    }

    /**
     * @param array<string> $writeTools
     */
    public function setWriteTools(array $writeTools): static
    {
        $this->writeTools = array_values($writeTools);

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
    #[Serialize]
    public function getExplicitReadTools(): array
    {
        return $this->explicitReadTools ?? [];
    }

    /**
     * @param array<string> $explicitReadTools
     */
    public function setExplicitReadTools(array $explicitReadTools): static
    {
        $this->explicitReadTools = array_values($explicitReadTools);

        return $this;
    }

    public function getExpiresAt(): ?DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function setExpiresAt(?DateTimeImmutable $expiresAt): static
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

    public function getLastUsedAt(): ?DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function setLastUsedAt(?DateTimeImmutable $lastUsedAt): static
    {
        $this->lastUsedAt = $lastUsedAt;

        return $this;
    }

    public function getChannel(): ApiLogChannel
    {
        return $this->channel;
    }

    public function setChannel(ApiLogChannel $channel): static
    {
        $this->channel = $channel;

        return $this;
    }

    /**
     * @return list<string>
     */
    public function getAllowedIps(): array
    {
        return $this->allowedIps ?? [];
    }

    /**
     * @param array<string> $allowedIps
     */
    public function setAllowedIps(array $allowedIps): static
    {
        $this->allowedIps = array_map(trim(...), $allowedIps) |> array_values(...);

        return $this;
    }

    public function getReplacedAt(): ?DateTimeImmutable
    {
        return $this->replacedAt;
    }

    public function setReplacedAt(?DateTimeImmutable $replacedAt): static
    {
        $this->replacedAt = $replacedAt;

        return $this;
    }
}
