<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Entity;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertSeverity;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertState;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertStatus;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertEvidenceHandler;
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

#[ORM\MappedSuperclass]
abstract class AbstractApiAlert implements IdentifiableInterface, TimeTrackingInterface, UserTrackingInterface
{
    use IdentityIntTrait;
    use TimeTrackingTrait;
    use UserTrackingTrait;

    public const int MUTE_DAYS = 30;
    public const int RULE_COUNTS_DAYS = 30;
    public const int OWNER_VISIBLE_DAYS = 30;
    public const int OWNER_LIST_LIMIT = 20;
    public const int NOTE_MAX_LENGTH = 1_000;
    public const int RULE_MAX_LENGTH = 32;
    public const int CREDENTIAL_NAME_MAX_LENGTH = 255;

    #[ORM\Column(type: Types::STRING, length: self::RULE_MAX_LENGTH)]
    #[Serialize]
    protected string $rule = '';

    #[ORM\Column(enumType: ApiAlertSeverity::class)]
    #[Serialize]
    protected ApiAlertSeverity $severity = ApiAlertSeverity::Default;

    // Kept next to severity for order[severity]: the enum values do not sort by importance.
    #[ORM\Column(type: Types::SMALLINT)]
    protected int $severityOrder = 1;

    #[ORM\Column(enumType: ApiAlertStatus::class)]
    #[Serialize]
    protected ApiAlertStatus $status = ApiAlertStatus::Default;

    #[ORM\Column(nullable: true, enumType: ApiAlertResolution::class)]
    #[Serialize]
    protected ?ApiAlertResolution $resolution = null;

    #[ORM\Column(enumType: ApiLogChannel::class)]
    #[Serialize]
    protected ApiLogChannel $channel = ApiLogChannel::Default;

    #[ORM\ManyToOne(targetEntity: AnzuUser::class)]
    #[ORM\JoinColumn(nullable: false)]
    #[Serialize(handler: EntityIdHandler::class)]
    // @phpstan-ignore doctrine.associationType (as AbstractMcpOAuthGrant: a new alert has no owner until the factory sets it)
    protected ?AnzuUser $user = null;

    #[ORM\Column(enumType: McpAuthMethod::class)]
    #[Serialize]
    protected McpAuthMethod $credentialType = McpAuthMethod::Default;

    #[ORM\Column(type: Types::INTEGER)]
    #[Serialize]
    protected int $credentialId = 0;

    // Names that differ only in letter case or accents are different clients, as in PHP and in the API log.
    #[ORM\Column(type: Types::STRING, length: self::CREDENTIAL_NAME_MAX_LENGTH, options: ['collation' => 'utf8mb4_bin'])]
    #[Serialize]
    protected string $credentialName = '';

    #[ORM\Column(type: Types::STRING, length: AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH, nullable: true)]
    #[Serialize]
    protected ?string $credentialClientId = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    #[Serialize]
    protected DateTimeImmutable $firstSeenAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    #[Serialize]
    protected DateTimeImmutable $lastSeenAt;

    #[ORM\Column(type: Types::INTEGER)]
    #[Serialize]
    protected int $occurrences = 1;

    /**
     * @var array<string, mixed>
     */
    #[ORM\Column(type: Types::JSON)]
    #[Serialize(handler: ApiAlertEvidenceHandler::class)]
    protected array $evidence = [];

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    #[Serialize]
    protected ?DateTimeImmutable $ownerNotifiedAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    #[Serialize]
    protected ?DateTimeImmutable $ownerConfirmedAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    #[Serialize]
    protected ?DateTimeImmutable $resolvedAt = null;

    #[ORM\ManyToOne(targetEntity: AnzuUser::class)]
    #[ORM\JoinColumn(nullable: true)]
    #[Serialize(handler: EntityIdHandler::class)]
    protected ?AnzuUser $resolvedBy = null;

    #[ORM\Column(type: Types::STRING, length: self::NOTE_MAX_LENGTH, nullable: true)]
    #[Serialize]
    protected ?string $note = null;

    #[ORM\Version]
    #[ORM\Column(type: Types::INTEGER, options: ['default' => 1])]
    #[Serialize]
    protected int $lockingVersion = 1;

    // @phpstan-ignore doctrine.finalConstructor (ApiAlertFactory instantiates the configured class-string without arguments)
    final public function __construct()
    {
        $this->firstSeenAt = AnzuApp::date();
        $this->lastSeenAt = AnzuApp::date();
    }

    public function isOpen(): bool
    {
        return $this->status->is(ApiAlertStatus::Open);
    }

    #[Serialize]
    public function getState(): ApiAlertState
    {
        return ApiAlertState::createFromResolution(
            resolution: $this->resolution,
            ownerConfirmed: $this->ownerConfirmedAt instanceof DateTimeImmutable,
        );
    }

    public function getMcpConnection(): McpConnection
    {
        return new McpConnection(
            authMethod: $this->credentialType,
            id: $this->credentialId,
            clientId: $this->credentialClientId,
            clientName: $this->credentialName,
            channel: $this->channel,
        );
    }

    public function getRule(): string
    {
        return $this->rule;
    }

    public function setRule(string $rule): static
    {
        $this->rule = $rule;

        return $this;
    }

    public function getSeverity(): ApiAlertSeverity
    {
        return $this->severity;
    }

    public function setSeverity(ApiAlertSeverity $severity): static
    {
        $this->severity = $severity;
        $this->severityOrder = $severity->getOrder();

        return $this;
    }

    public function getSeverityOrder(): int
    {
        return $this->severityOrder;
    }

    public function getStatus(): ApiAlertStatus
    {
        return $this->status;
    }

    public function setStatus(ApiAlertStatus $status): static
    {
        $this->status = $status;

        return $this;
    }

    public function getResolution(): ?ApiAlertResolution
    {
        return $this->resolution;
    }

    public function setResolution(?ApiAlertResolution $resolution): static
    {
        $this->resolution = $resolution;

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

    public function getUser(): AnzuUser
    {
        if (null === $this->user) {
            throw new LogicException('API alert user is not set.');
        }

        return $this->user;
    }

    public function setUser(AnzuUser $user): static
    {
        $this->user = $user;

        return $this;
    }

    public function getCredentialType(): McpAuthMethod
    {
        return $this->credentialType;
    }

    public function setCredentialType(McpAuthMethod $credentialType): static
    {
        $this->credentialType = $credentialType;

        return $this;
    }

    public function getCredentialId(): int
    {
        return $this->credentialId;
    }

    public function setCredentialId(int $credentialId): static
    {
        $this->credentialId = $credentialId;

        return $this;
    }

    public function getCredentialName(): string
    {
        return $this->credentialName;
    }

    public function setCredentialName(string $credentialName): static
    {
        $this->credentialName = $credentialName;

        return $this;
    }

    public function getCredentialClientId(): ?string
    {
        return $this->credentialClientId;
    }

    public function setCredentialClientId(?string $credentialClientId): static
    {
        $this->credentialClientId = $credentialClientId;

        return $this;
    }

    public function getFirstSeenAt(): DateTimeImmutable
    {
        return $this->firstSeenAt;
    }

    public function setFirstSeenAt(DateTimeImmutable $firstSeenAt): static
    {
        $this->firstSeenAt = $firstSeenAt;

        return $this;
    }

    public function getLastSeenAt(): DateTimeImmutable
    {
        return $this->lastSeenAt;
    }

    public function setLastSeenAt(DateTimeImmutable $lastSeenAt): static
    {
        $this->lastSeenAt = $lastSeenAt;

        return $this;
    }

    public function getOccurrences(): int
    {
        return $this->occurrences;
    }

    public function setOccurrences(int $occurrences): static
    {
        $this->occurrences = $occurrences;

        return $this;
    }

    /**
     * @return array<string, mixed>
     */
    public function getEvidence(): array
    {
        return $this->evidence;
    }

    /**
     * @param array<string, mixed> $evidence
     */
    public function setEvidence(array $evidence): static
    {
        $this->evidence = $evidence;

        return $this;
    }

    public function getOwnerNotifiedAt(): ?DateTimeImmutable
    {
        return $this->ownerNotifiedAt;
    }

    public function setOwnerNotifiedAt(?DateTimeImmutable $ownerNotifiedAt): static
    {
        $this->ownerNotifiedAt = $ownerNotifiedAt;

        return $this;
    }

    public function getOwnerConfirmedAt(): ?DateTimeImmutable
    {
        return $this->ownerConfirmedAt;
    }

    public function setOwnerConfirmedAt(?DateTimeImmutable $ownerConfirmedAt): static
    {
        $this->ownerConfirmedAt = $ownerConfirmedAt;

        return $this;
    }

    public function getResolvedAt(): ?DateTimeImmutable
    {
        return $this->resolvedAt;
    }

    public function setResolvedAt(?DateTimeImmutable $resolvedAt): static
    {
        $this->resolvedAt = $resolvedAt;

        return $this;
    }

    public function getResolvedBy(): ?AnzuUser
    {
        return $this->resolvedBy;
    }

    public function setResolvedBy(?AnzuUser $resolvedBy): static
    {
        $this->resolvedBy = $resolvedBy;

        return $this;
    }

    public function getNote(): ?string
    {
        return $this->note;
    }

    public function setNote(?string $note): static
    {
        $this->note = $note;

        return $this;
    }

    public function getLockingVersion(): int
    {
        return $this->lockingVersion;
    }
}
