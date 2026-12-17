<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\PersonalAccessToken\Facade;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Event\McpConnectionRevokedEvent;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\Data\Entity\PersonalAccessToken;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Log\Collector\ApiLogCollector;
use AnzuSystems\CommonBundle\Log\Model\ApiLog;
use AnzuSystems\CommonBundle\Mcp\McpToolDefinitions;
use AnzuSystems\CommonBundle\Mcp\Model\McpToolDefinition;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolAccessChecker;
use AnzuSystems\CommonBundle\Messenger\Message\ApiLogMessage;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogConnectionOperation;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\Persistence\ManagerRegistry;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Validator\ConstraintViolationList;
use Symfony\Component\Validator\Validator\ValidatorInterface;

final class PersonalAccessTokenFacadeTest extends TestCase
{
    private const int USER_ID = 42;
    private const string WRITE_TOOL = 'example_write';
    private const string READ_TOOL = 'example_read';
    private const string GRANTED_PERMISSION = 'example_granted';
    private const string TOKEN_HASH_KEY = 'example-token-hash-key-of-at-least-sixty-four-characters-0123456789';
    private const string NEW_TOKEN_PATTERN = '~^anzu_pat_([0-9a-f]{16})_[0-9a-f]{64}\z~';
    private const string RULE = 'TEST_CALLS';
    private const int ALERT_ID = 7;

    private PersonalAccessTokenFacade $facade;
    private McpTokenUtil $tokenUtil;
    private ?object $persistedEntity = null;

    /**
     * @var list<array<string, mixed>>
     */
    private array $sentRecords = [];

    /**
     * @var list<McpConnectionRevokedEvent>
     */
    private array $revokedEvents = [];

    public static function setUpBeforeClass(): void
    {
        AnzuApp::init(
            appNamespace: 'anzusystems',
            appSystem: 'authbundle',
            appVersion: 'test',
            appReadOnlyMode: false,
            projectDir: sys_get_temp_dir(),
            appEnv: 'test',
        );
    }

    protected function setUp(): void
    {
        $innerValidator = $this->createStub(ValidatorInterface::class);
        $innerValidator->method('validate')
            ->willReturn(new ConstraintViolationList());

        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('persist')
            ->willReturnCallback(function (object $entity): void {
                $this->persistedEntity = $entity;
            });

        $currentUserProvider = $this->createStub(CurrentAnzuUserProvider::class);
        $currentUserProvider->method('getCurrentUser')
            ->willReturn($this->createConfiguredStub(AnzuUser::class, ['getId' => self::USER_ID]));

        $manager = new PersonalAccessTokenManager();
        $manager->setEntityManager($entityManager);
        $manager->setCurrentAnzuUserProvider($currentUserProvider);

        $repositoryEntityManager = $this->createStub(EntityManagerInterface::class);
        $repositoryEntityManager->method('getClassMetadata')
            ->willReturn(new ClassMetadata(PersonalAccessToken::class));
        $registry = $this->createStub(ManagerRegistry::class);
        $registry->method('getManagerForClass')
            ->willReturn($repositoryEntityManager);

        $security = $this->createStub(Security::class);
        $security->method('isGranted')
            ->willReturnCallback(static fn (mixed $attribute): bool => self::GRANTED_PERMISSION === $attribute);

        $toolDefinitions = new McpToolDefinitions([
            self::READ_TOOL => new McpToolDefinition(permission: self::GRANTED_PERMISSION, readOnly: true),
            self::WRITE_TOOL => new McpToolDefinition(permission: self::GRANTED_PERMISSION),
        ]);
        $tokenConfiguration = new McpTokenConfiguration(
            configuredTokenHashKey: self::TOKEN_HASH_KEY,
            configuredTokenFormat: McpTokenFormat::New->value,
        );
        $this->tokenUtil = new McpTokenUtil($tokenConfiguration);
        $this->sentRecords = [];
        $this->revokedEvents = [];
        $messageBus = $this->createStub(MessageBusInterface::class);
        $messageBus->method('dispatch')
            ->willReturnCallback(function (object $message): Envelope {
                if ($message instanceof ApiLogMessage) {
                    $this->sentRecords[] = $message->record;
                }

                return new Envelope($message);
            });
        $eventDispatcher = new EventDispatcher();
        $eventDispatcher->addListener(McpConnectionRevokedEvent::class, function (McpConnectionRevokedEvent $event): void {
            $this->revokedEvents[] = $event;
        });
        $this->facade = new PersonalAccessTokenFacade(
            validator: new Validator($innerValidator),
            manager: $manager,
            repository: new PersonalAccessTokenRepository($registry, PersonalAccessToken::class),
            toolResolver: new PersonalAccessTokenToolResolver(
                toolAccessChecker: new McpToolAccessChecker(toolDefinitions: $toolDefinitions, security: $security),
                toolDefinitions: $toolDefinitions,
            ),
            grantableToolsValidator: new PersonalAccessTokenGrantableToolsValidator(),
            tokenUtil: $this->tokenUtil,
            tokenConfiguration: $tokenConfiguration,
            connectionEventFacade: new McpConnectionEventFacade(
                apiLogCollector: new ApiLogCollector(messageBus: $messageBus, requestStack: new RequestStack(), enabled: true),
                eventDispatcher: $eventDispatcher,
                logger: new NullLogger(),
            ),
            entityClass: PersonalAccessToken::class,
        );
        $this->persistedEntity = null;
    }

    public function testCreateProducesPrefixedTokenMatchingStoredHash(): void
    {
        $user = $this->createConfiguredStub(AnzuUser::class, ['getId' => self::USER_ID]);

        $result = $this->facade->create($user, 'test-token');

        self::assertStringStartsWith(AbstractPersonalAccessToken::TOKEN_PREFIX, $result->token);
        self::assertMatchesRegularExpression(self::NEW_TOKEN_PATTERN, $result->token);
        preg_match(pattern: self::NEW_TOKEN_PATTERN, subject: $result->token, matches: $matches);
        self::assertSame($matches[1], $result->personalAccessToken->getSelector());
        $plainToken = $this->tokenUtil->createPlainTokenFromValue(McpTokenKind::PersonalAccessToken, $result->token);
        self::assertNotNull($plainToken);
        self::assertSame($this->tokenUtil->createTokenHash($plainToken, self::USER_ID), $result->personalAccessToken->getTokenHash());
        self::assertSame('test-token', $result->personalAccessToken->getName());
        self::assertSame($user, $result->personalAccessToken->getUser());
        self::assertSame([], $result->personalAccessToken->getWriteTools());
        self::assertSame($result->personalAccessToken, $this->persistedEntity);
    }

    public function testCreateStoresRequestedWriteTools(): void
    {
        $result = $this->facade->create(
            user: $this->createConfiguredStub(AnzuUser::class, []),
            name: 'test-token',
            writeTools: [self::WRITE_TOOL],
        );

        self::assertSame([self::WRITE_TOOL], $result->personalAccessToken->getWriteTools());
    }

    public function testCreateStoresRequestedReadTools(): void
    {
        $result = $this->facade->create(
            user: $this->createConfiguredStub(AnzuUser::class, []),
            name: 'test-token',
            readTools: [self::READ_TOOL],
        );

        self::assertSame([self::READ_TOOL], $result->personalAccessToken->getReadTools());
    }

    public function testCreateWithoutReadToolsDoesNotNarrowTheToken(): void
    {
        $result = $this->facade->create($this->createConfiguredStub(AnzuUser::class, []), 'test-token');

        self::assertNull($result->personalAccessToken->getReadTools());
    }

    public function testCreateRespectsExplicitExpiresAt(): void
    {
        $expiresAt = new DateTimeImmutable('+3 days');

        $result = $this->facade->create($this->createConfiguredStub(AnzuUser::class, []), 'test-token', $expiresAt);

        self::assertSame($expiresAt, $result->personalAccessToken->getExpiresAt());
    }

    public function testCreateNeverExpiringToken(): void
    {
        $result = $this->facade->create(
            $this->createConfiguredStub(AnzuUser::class, []),
            'test-token',
            neverExpires: true,
        );

        self::assertNull($result->personalAccessToken->getExpiresAt());
    }

    public function testCreateRejectsExpiresAtCombinedWithNeverExpires(): void
    {
        $this->expectException(ValidationException::class);

        $this->facade->create(
            $this->createConfiguredStub(AnzuUser::class, []),
            'test-token',
            new DateTimeImmutable('+3 days'),
            neverExpires: true,
        );
    }

    public function testCreateRecordsTheConnection(): void
    {
        $this->facade->create($this->createConfiguredStub(AnzuUser::class, ['getId' => self::USER_ID]), 'test-token');

        self::assertSame([[ApiLogConnectionOperation::Created->value, null]], $this->collectConnectionRecords());
    }

    public function testRevokeIsIdempotent(): void
    {
        $result = $this->facade->create($this->createConfiguredStub(AnzuUser::class, []), 'test-token');
        $revoked = $this->facade->revoke(personalAccessToken: $result->personalAccessToken, cause: McpConnectionRevocationCause::createByUser());
        $revokedAt = $revoked->getRevokedAt();

        self::assertTrue($revoked->isRevoked());
        self::assertSame($revokedAt, $this->facade->revoke(personalAccessToken: $revoked, cause: McpConnectionRevocationCause::createByUser())->getRevokedAt());
        self::assertSame(
            [[ApiLogConnectionOperation::Created->value, null], [ApiLogConnectionOperation::Revoked->value, ['byUserId' => null]]],
            $this->collectConnectionRecords(),
        );
        self::assertCount(1, $this->revokedEvents);
        self::assertSame(ApiLogConnectionOperation::Revoked, $this->revokedEvents[0]->revocation->operation);
    }

    public function testRevokeAutomatically(): void
    {
        $result = $this->facade->create($this->createConfiguredStub(AnzuUser::class, []), 'test-token');

        $this->facade->revoke(personalAccessToken: $result->personalAccessToken, cause: McpConnectionRevocationCause::createAuto(rule: self::RULE, alertId: self::ALERT_ID));
        $this->facade->revoke(personalAccessToken: $result->personalAccessToken, cause: McpConnectionRevocationCause::createAuto(rule: self::RULE, alertId: self::ALERT_ID));

        self::assertTrue($result->personalAccessToken->isRevoked());
        self::assertSame(
            [[ApiLogConnectionOperation::Created->value, null], [ApiLogConnectionOperation::AutoRevoked->value, ['rule' => self::RULE, 'alertId' => self::ALERT_ID]]],
            $this->collectConnectionRecords(),
        );
        self::assertCount(1, $this->revokedEvents);
        self::assertSame(ApiLogConnectionOperation::AutoRevoked, $this->revokedEvents[0]->revocation->operation);
    }

    /**
     * @return list<array{mixed, mixed}>
     */
    private function collectConnectionRecords(): array
    {
        return array_map(
            static fn (array $record): array => [$record[ApiLog::FIELD_OPERATION], $record[ApiLog::FIELD_PARAMS]],
            $this->sentRecords,
        );
    }
}
