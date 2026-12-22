<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\DependencyInjection;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Command\CreatePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\ListPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\NotifyExpiringPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\RevokePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\UpdatePersonalAccessTokenToolsCommand;
use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Configuration\OAuth2Configuration;
use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthAuthorizationRequestController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthGrantController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthServerController;
use AnzuSystems\AuthBundle\DependencyInjection\AnzuSystemsAuthExtension;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Builder\ApiAlertDetectionContextBuilder;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertConnectionFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertDetectionFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRevocationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRuleFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleConfigFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertRuleDtoFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Factory\ApiAlertWindowHourFactory;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertRuleSettingManager;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\ApiAlertNotificationFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Notification\NoopApiAlertNotifier;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertHistoryResolver;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints\ApiAlertRuleUpdateValidValidator;
use AnzuSystems\AuthBundle\Domain\McpConnection\Checker\McpTokenFailureLogChecker;
use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Resolver\McpTokenCredentialResolver;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\HttpClient\GithubSecretScanningClient;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\GithubSecretScanningKeyResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\Handler\McpOAuthRequestDecidedExceptionHandler;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthAuthorizationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthClientRegistrationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthGrantFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\HttpClient\McpOAuthClientMetadataClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Resolver\McpOAuthClientResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthUsedRefreshTokenStore;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\Constraints\PersonalAccessTokenToolsValidator;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Domain\Process\GrantAccessOnResponseProcess;
use AnzuSystems\AuthBundle\Domain\Process\OAuth2\GrantAccessByOAuth2TokenProcess;
use AnzuSystems\AuthBundle\Domain\Process\RefreshTokenProcess;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Event\Listener\LogoutListener;
use AnzuSystems\AuthBundle\Security\Authentication\McpOAuthAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\AuthenticationFailureHandler;
use AnzuSystems\AuthBundle\Security\AuthenticationSuccessHandler;
use AnzuSystems\AuthBundle\Security\PersonalAccessTokenToolScopeProvider;
use AnzuSystems\AuthBundle\Security\Voter\McpVoter;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonThresholdHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonValueHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertEvidenceHandler;
use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlert;
use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlertRuleSetting;
use AnzuSystems\AuthBundle\Tests\Data\Entity\McpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\Data\Entity\PersonalAccessToken;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\ApiUsage\ApiUsageAnomalyDetectorInterface;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScopeProviderInterface;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Yaml\Parser;
use Throwable;

final class AnzuSystemsAuthExtensionTest extends TestCase
{
    private const array PERSONAL_ACCESS_TOKEN_CONFIG = [
        'enabled' => true,
        'entity_class' => PersonalAccessToken::class,
    ];
    private const array MCP_OAUTH_CONFIG = [
        'enabled' => true,
        'entity_class' => McpOAuthGrant::class,
        'issuer' => 'https://mcp.example.com',
        'resource_route' => '_mcp_endpoint_example',
        'resource_name' => 'Example',
        'consent_url' => 'https://admin.example.com/consent/{requestId}',
        'redis_service_id' => 'AppRedis',
        'rate_limiter' => 'limiter.mcp_oauth',
        'client_metadata' => [
            'allowed_hosts' => ['client.example.com'],
        ],
    ];
    private const string REGISTRATION_CLIENT_ID = 'example-app';
    private const string REGISTRATION_CLIENT_NAME = 'Example App';
    private const string REGISTRATION_PREFIX = 'https://redirect.example.com/r/app-';
    private const array REGISTRATION_CLIENT = [
        'client_id' => self::REGISTRATION_CLIENT_ID,
        'client_name' => self::REGISTRATION_CLIENT_NAME,
        'redirect_uri_prefix' => self::REGISTRATION_PREFIX,
    ];
    private const array REGISTRATION_CLIENT_ARGUMENTS = [
        '$clientId' => self::REGISTRATION_CLIENT_ID,
        '$clientName' => self::REGISTRATION_CLIENT_NAME,
        '$redirectUriPrefix' => self::REGISTRATION_PREFIX,
        '$rotateRefreshToken' => true,
    ];
    private const string OTHER_REGISTRATION_CLIENT_ID = 'other-app';
    private const string OTHER_REGISTRATION_PREFIX = 'https://redirect.example.com/r/other-app-';
    private const string ENV_TOKEN_HASH_KEY = '%env(AUTH_TOKEN_HASH_KEY)%';
    private const string ENV_TOKEN_FORMAT = '%env(AUTH_TOKEN_FORMAT)%';
    private const string ENV_PLACEHOLDER_FORMAT = '%%env(%s)%%';
    private const array API_ALERT_CONFIG = [
        'enabled' => true,
        'entity_class' => ApiAlert::class,
        'rule_setting_entity_class' => ApiAlertRuleSetting::class,
    ];
    private const array API_ALERT_SERVICES = [
        ApiAlertRepository::class,
        ApiAlertRuleSettingRepository::class,
        ApiAlertFactory::class,
        ApiAlertManager::class,
        ApiAlertRuleSettingManager::class,
        ApiAlertRuleProvider::class,
        ApiAlertConnectionResolver::class,
        ApiAlertConnectionFacade::class,
        ApiAlertDetectionContextBuilder::class,
        ApiAlertHistoryResolver::class,
        ApiAlertDetectionFacade::class,
        ApiAlertRevocationFacade::class,
        ApiAlertFacade::class,
        ApiAlertRuleFacade::class,
        ApiAlertNotificationFacade::class,
        ApiAlertRuleConfigFactory::class,
        ApiAlertRuleDtoFactory::class,
        ApiAlertWindowHourFactory::class,
        ApiAlertRuleUpdateValidValidator::class,
        ApiAlertComparisonValueHandler::class,
        ApiAlertComparisonThresholdHandler::class,
        ApiAlertEvidenceHandler::class,
        NoopApiAlertNotifier::class,
        ApiAlertNotifierInterface::class,
        ApiUsageAnomalyDetectorInterface::class,
    ];

    private ?ContainerBuilder $configuration;

    protected function tearDown(): void
    {
        $this->configuration = null;
    }

    public function testEmptyConfiguration(): void
    {
        $this->configuration = new ContainerBuilder();
        $loader = new AnzuSystemsAuthExtension();
        $config = $this->getEmptyConfig();
        $loader->load([$config], $this->configuration);

        $this->assertParameter(null, 'anzu_systems.auth_bundle.cookie.domain');
        $this->assertParameter(true, 'anzu_systems.auth_bundle.cookie.secure');
        $this->assertParameter('anz_di', 'anzu_systems.auth_bundle.cookie.device_id_name');
        $this->assertParameter('anz_jp', 'anzu_systems.auth_bundle.cookie.jwt.payload_part_name');
        $this->assertParameter('anz_js', 'anzu_systems.auth_bundle.cookie.jwt.signature_part_name');
        $this->assertParameter('anz_js', 'anzu_systems.auth_bundle.cookie.jwt.signature_part_name');

        $this->assertParameter('anz_rt', 'anzu_systems.auth_bundle.cookie.refresh_token.name');
        $this->assertParameter(31_536_000, 'anzu_systems.auth_bundle.cookie.refresh_token.lifetime');
        $this->assertParameter('anz_rte', 'anzu_systems.auth_bundle.cookie.refresh_token.existence_name');

        $this->assertParameter('anz', 'anzu_systems.auth_bundle.jwt.audience');
        $this->assertParameter('ES256', 'anzu_systems.auth_bundle.jwt.algorithm');
        $this->assertParameter('foo_public_cert', 'anzu_systems.auth_bundle.jwt.public_cert');
        $this->assertParameter('foo_private_cert', 'anzu_systems.auth_bundle.jwt.private_cert');
        $this->assertParameter(3_600, 'anzu_systems.auth_bundle.jwt.lifetime');

        $this->assertNotHasDefinition(AuthenticationSuccessHandler::class);
        $this->assertNotHasDefinition(AuthenticationFailureHandler::class);
        $this->assertNotHasDefinition(GrantAccessOnResponseProcess::class);
        $this->assertNotHasDefinition(RefreshTokenProcess::class);
        $this->assertNotHasDefinition(LogoutListener::class);
        $this->assertNotHasDefinition(OAuth2Configuration::class);
        $this->assertNotHasDefinition(GrantAccessByOAuth2TokenProcess::class);
        $this->assertNotHasDefinition(PersonalAccessTokenRepository::class);
        $this->assertNotHasDefinition(PersonalAccessTokenFacade::class);
        $this->assertNotHasDefinition(PersonalAccessTokenAuthenticator::class);
        $this->assertNotHasDefinition(PersonalAccessTokenExpiryNotifierInterface::class);
        $this->assertNotHasDefinition(McpOAuthConfiguration::class);
        $this->assertNotHasDefinition(McpVoter::class);
    }

    public function testPersonalAccessTokenConfiguration(): void
    {
        $this->configuration = new ContainerBuilder();
        $loader = new AnzuSystemsAuthExtension();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = [
            'enabled' => true,
            'entity_class' => PersonalAccessToken::class,
        ];
        $loader->load([$config], $this->configuration);

        $this->assertHasDefinition(PersonalAccessTokenRepository::class);
        $this->assertHasDefinition(PersonalAccessTokenManager::class);
        $this->assertHasDefinition(PersonalAccessTokenFacade::class);
        $this->assertHasDefinition(PersonalAccessTokenExpiryNotifierInterface::class);
        $this->assertHasDefinition(PersonalAccessTokenAuthenticator::class);
        $this->assertHasDefinition(McpTokenFailureLogChecker::class);
        $credentialResolver = $this->configuration->getDefinition(McpTokenCredentialResolver::class);
        self::assertNull($credentialResolver->getArgument('$grantRepository'));
        self::assertNull($credentialResolver->getArgument('$accessTokenStore'));
        $this->assertHasDefinition(CreatePersonalAccessTokenCommand::class);
        $this->assertHasDefinition(ListPersonalAccessTokensCommand::class);
        $this->assertHasDefinition(RevokePersonalAccessTokenCommand::class);
        $this->assertHasDefinition(UpdatePersonalAccessTokenToolsCommand::class);
        $this->assertHasDefinition(NotifyExpiringPersonalAccessTokensCommand::class);
        $this->assertHasDefinition(PersonalAccessTokenGrantableToolsValidator::class);
        $this->assertNotHasDefinition(McpVoter::class);
        $this->assertHasDefinition(PersonalAccessTokenToolResolver::class);
        $this->assertHasDefinition(PersonalAccessTokenToolsValidator::class);
        $this->assertHasDefinition(PersonalAccessTokenToolScopeProvider::class);
        self::assertSame(
            PersonalAccessTokenToolScopeProvider::class,
            (string) $this->configuration->getAlias(McpToolScopeProviderInterface::class),
        );

        $repositoryArguments = $this->configuration->getDefinition(PersonalAccessTokenRepository::class)->getArguments();
        self::assertSame(PersonalAccessToken::class, $repositoryArguments['$entityClass']);

        $facadeArguments = $this->configuration->getDefinition(PersonalAccessTokenFacade::class)->getArguments();
        self::assertSame(PersonalAccessToken::class, $facadeArguments['$entityClass']);

        $this->assertHasDefinition(McpTokenConfiguration::class);
        $this->assertHasDefinition(McpTokenUtil::class);
        $tokenConfigurationArguments = $this->configuration->getDefinition(McpTokenConfiguration::class)->getArguments();
        self::assertSame('', $tokenConfigurationArguments['$configuredTokenHashKey']);
        self::assertSame('new', $tokenConfigurationArguments['$configuredTokenFormat']);
    }

    public function testTokenOptionsTakeEnvPlaceholders(): void
    {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = [
            'token_hash_key' => self::ENV_TOKEN_HASH_KEY,
            'token_format' => self::ENV_TOKEN_FORMAT,
        ] + self::PERSONAL_ACCESS_TOKEN_CONFIG;

        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);

        $tokenConfigurationArguments = $this->configuration->getDefinition(McpTokenConfiguration::class)->getArguments();
        self::assertSame(
            self::ENV_TOKEN_HASH_KEY,
            $this->configuration->resolveEnvPlaceholders($tokenConfigurationArguments['$configuredTokenHashKey'], self::ENV_PLACEHOLDER_FORMAT),
        );
        self::assertSame(
            self::ENV_TOKEN_FORMAT,
            $this->configuration->resolveEnvPlaceholders($tokenConfigurationArguments['$configuredTokenFormat'], self::ENV_PLACEHOLDER_FORMAT),
        );
    }

    public function testCreateRoleIsRefused(): void
    {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = [
            'enabled' => true,
            'entity_class' => PersonalAccessToken::class,
            'create_role' => 'ROLE_INTEGRATION',
        ];

        $this->expectException(InvalidConfigurationException::class);

        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);
    }

    public function testMcpOAuthConfiguration(): void
    {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = self::PERSONAL_ACCESS_TOKEN_CONFIG;
        $config['mcp_oauth'] = self::MCP_OAUTH_CONFIG;
        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);

        foreach ([
            McpOAuthConfiguration::class,
            McpOAuthGrantRepository::class,
            McpOAuthGrantFactory::class,
            McpOAuthResponseFactory::class,
            McpOAuthClientMetadataClient::class,
            McpOAuthClientResolver::class,
            McpOAuthRateLimiter::class,
            McpOAuthAuthorizationRequestStore::class,
            McpOAuthCodeStore::class,
            McpOAuthAccessTokenStore::class,
            McpOAuthUsedRefreshTokenStore::class,
            McpOAuthAuthorizationFacade::class,
            McpOAuthTokenFacade::class,
            McpOAuthGrantFacade::class,
            McpOAuthClientRegistrationFacade::class,
            McpOAuthAccessTokenAuthenticator::class,
            McpVoter::class,
            McpOAuthRequestDecidedExceptionHandler::class,
            McpOAuthServerController::class,
            McpOAuthAuthorizationRequestController::class,
            McpOAuthGrantController::class,
        ] as $serviceId) {
            $this->assertHasDefinition($serviceId);
        }

        $configurationArguments = $this->configuration->getDefinition(McpOAuthConfiguration::class)->getArguments();
        self::assertSame('https://mcp.example.com', $configurationArguments['$issuer']);
        self::assertSame('_mcp_endpoint_example', $configurationArguments['$resourceRoute']);
        self::assertSame('Example', $configurationArguments['$resourceName']);
        self::assertSame('https://admin.example.com/consent/{requestId}', $configurationArguments['$consentUrl']);
        self::assertSame(3_600, $configurationArguments['$accessTokenLifetime']);
        self::assertSame(2_592_000, $configurationArguments['$refreshTokenLifetime']);
        self::assertSame(7_776_000, $configurationArguments['$grantLifetime']);
        self::assertSame(['client.example.com'], $configurationArguments['$allowedClientHosts']);
        self::assertFalse($configurationArguments['$registrationEnabled']);
        self::assertSame([], $configurationArguments['$registrationClients']);

        self::assertSame(McpOAuthGrant::class, $this->configuration->getDefinition(McpOAuthGrantRepository::class)->getArgument('$entityClass'));
        self::assertSame(McpOAuthGrant::class, $this->configuration->getDefinition(McpOAuthGrantFactory::class)->getArgument('$entityClass'));
        self::assertSame('AppRedis', (string) $this->configuration->getDefinition(McpOAuthCodeStore::class)->getArgument('$redis'));
        self::assertSame('cache.app', (string) $this->configuration->getDefinition(McpOAuthClientResolver::class)->getArgument('$cache'));
        self::assertSame('http_client', (string) $this->configuration->getDefinition(McpOAuthClientMetadataClient::class)->getArgument('$httpClient'));
        self::assertSame('limiter.mcp_oauth', (string) $this->configuration->getDefinition(McpOAuthRateLimiter::class)->getArgument('$rateLimiterFactory'));
        self::assertSame('http_client', (string) $this->configuration->getDefinition(GithubSecretScanningClient::class)->getArgument('$httpClient'));
        self::assertSame('cache.app', (string) $this->configuration->getDefinition(GithubSecretScanningKeyResolver::class)->getArgument('$cache'));
        $credentialResolver = $this->configuration->getDefinition(McpTokenCredentialResolver::class);
        self::assertSame(McpOAuthGrantRepository::class, (string) $credentialResolver->getArgument('$grantRepository'));
        self::assertSame(McpOAuthAccessTokenStore::class, (string) $credentialResolver->getArgument('$accessTokenStore'));
    }

    /**
     * @param array<string, mixed> $apiAlertConfig
     */
    #[DataProvider('apiAlertDataProvider')]
    public function testApiAlertConfiguration(array $apiAlertConfig, bool $mcpOAuthEnabled): void
    {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = self::PERSONAL_ACCESS_TOKEN_CONFIG;
        if ($mcpOAuthEnabled) {
            $config['mcp_oauth'] = self::MCP_OAUTH_CONFIG;
        }
        $config['api_alert'] = $apiAlertConfig;
        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);

        foreach (self::API_ALERT_SERVICES as $serviceId) {
            $this->assertHasDefinition($serviceId);
        }
        self::assertSame(NoopApiAlertNotifier::class, (string) $this->configuration->getAlias(ApiAlertNotifierInterface::class));
        self::assertSame(ApiAlertDetectionFacade::class, (string) $this->configuration->getAlias(ApiUsageAnomalyDetectorInterface::class));
        self::assertSame(
            ApiAlertRevocationFacade::class,
            $this->resolveReferencedServiceId($this->configuration->getDefinition(McpConnectionEventFacade::class)->getArgument('$alertRevocationFacade')),
        );
        $connectionResolver = $this->configuration->getDefinition(ApiAlertConnectionResolver::class);
        self::assertSame($apiAlertConfig['protected_roles'] ?? [], $connectionResolver->getArgument('$protectedRoles'));
        $contextBuilder = $this->configuration->getDefinition(ApiAlertDetectionContextBuilder::class);
        self::assertSame($apiAlertConfig['history_days'] ?? 30, $contextBuilder->getArgument('$historyDays'));
        self::assertSame($apiAlertConfig['history_days'] ?? 30, $this->configuration->getDefinition(ApiAlertFactory::class)->getArgument('$historyDays'));
        self::assertSame($apiAlertConfig['learning_days'] ?? 7, $contextBuilder->getArgument('$learningDays'));
        self::assertSame(
            $apiAlertConfig['history_cache_pool'] ?? null,
            $this->resolveReferencedServiceId($this->configuration->getDefinition(ApiAlertHistoryResolver::class)->getArgument('$cache')),
        );
        $expectedGrantRepository = $mcpOAuthEnabled ? McpOAuthGrantRepository::class : null;
        self::assertSame($expectedGrantRepository, $this->resolveReferencedServiceId($connectionResolver->getArgument('$grantRepository')));
        $connectionFacade = $this->configuration->getDefinition(ApiAlertConnectionFacade::class);
        self::assertSame($expectedGrantRepository, $this->resolveReferencedServiceId($connectionFacade->getArgument('$grantRepository')));
        self::assertSame(
            $mcpOAuthEnabled ? McpOAuthGrantManager::class : null,
            $this->resolveReferencedServiceId($connectionFacade->getArgument('$grantManager')),
        );
        self::assertSame(
            [ApiAlertRuleProvider::RULE_TAG => [[]]],
            $this->configuration->getAutoconfiguredInstanceof()[ApiAlertRuleInterface::class]->getTags(),
        );
        $ruleDefinition = new ChildDefinition('');
        foreach ($this->configuration->getAttributeAutoconfigurators()[AsApiAlertRule::class] ?? [] as $configurator) {
            $configurator($ruleDefinition, new AsApiAlertRule(channel: ApiLogChannel::Mcp));
        }
        self::assertSame(
            [ApiAlertRuleProvider::RULE_TAG => [[ApiAlertRuleProvider::RULE_TAG_CHANNEL => ApiLogChannel::Mcp->value]]],
            $ruleDefinition->getTags(),
        );
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function apiAlertDataProvider(): iterable
    {
        yield 'defaults without MCP OAuth' => [self::API_ALERT_CONFIG, false];
        yield 'every option with MCP OAuth' => [
            self::API_ALERT_CONFIG + [
                'protected_roles' => ['ROLE_EXAMPLE_ADMIN'],
                'history_days' => 14,
                'learning_days' => 3,
                'history_cache_pool' => 'cache.api_alert_history',
            ],
            true,
        ];
    }

    public function testApiAlertDisabledRegistersNothing(): void
    {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = self::PERSONAL_ACCESS_TOKEN_CONFIG;
        $config['mcp_oauth'] = self::MCP_OAUTH_CONFIG;
        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);

        foreach (self::API_ALERT_SERVICES as $serviceId) {
            $this->assertNotHasDefinition($serviceId);
        }
        self::assertNull($this->configuration->getDefinition(McpConnectionEventFacade::class)->getArgument('$alertRevocationFacade'));
        self::assertArrayNotHasKey(ApiAlertRuleInterface::class, $this->configuration->getAutoconfiguredInstanceof());
        self::assertArrayNotHasKey(AsApiAlertRule::class, $this->configuration->getAttributeAutoconfigurators());
    }

    /**
     * @param array<string, mixed> $apiAlertConfig
     * @param array<string, mixed> $personalAccessTokenConfig
     * @param class-string<Throwable> $expectedException
     */
    #[DataProvider('invalidApiAlertDataProvider')]
    public function testInvalidApiAlertConfiguration(
        array $apiAlertConfig,
        array $personalAccessTokenConfig,
        string $expectedException,
        string $expectedMessage,
    ): void {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = $personalAccessTokenConfig;
        $config['api_alert'] = $apiAlertConfig;

        $this->expectException($expectedException);
        $this->expectExceptionMessage($expectedMessage);

        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, class-string<Throwable>, string}>
     */
    public static function invalidApiAlertDataProvider(): iterable
    {
        foreach (['entity_class', 'rule_setting_entity_class'] as $option) {
            $config = self::API_ALERT_CONFIG;
            unset($config[$option]);

            yield 'without ' . $option => [
                $config,
                self::PERSONAL_ACCESS_TOKEN_CONFIG,
                InvalidArgumentException::class,
                sprintf('"anzu_systems_auth.api_alert.%s"', $option),
            ];
            yield $option . ' of another kind' => [
                [$option => PersonalAccessToken::class] + self::API_ALERT_CONFIG,
                self::PERSONAL_ACCESS_TOKEN_CONFIG,
                InvalidConfigurationException::class,
                sprintf('Invalid api_alert %s', $option),
            ];
        }
        yield 'history shorter than a week' => [
            ['history_days' => 6, 'learning_days' => 3] + self::API_ALERT_CONFIG,
            self::PERSONAL_ACCESS_TOKEN_CONFIG,
            InvalidConfigurationException::class,
            '"anzu_systems_auth.api_alert.history_days"',
        ];
        yield 'learning as long as the history' => [
            ['history_days' => 14, 'learning_days' => 14] + self::API_ALERT_CONFIG,
            self::PERSONAL_ACCESS_TOKEN_CONFIG,
            InvalidConfigurationException::class,
            'api_alert.learning_days must be lower than api_alert.history_days.',
        ];
        yield 'without personal access tokens' => [
            self::API_ALERT_CONFIG,
            ['enabled' => false],
            InvalidArgumentException::class,
            '"personal_access_token" section to be enabled',
        ];
    }

    /**
     * @param array<string, mixed> $registration
     * @param list<array<string, string|bool>> $expectedClientArguments
     */
    #[DataProvider('mcpOAuthRegistrationDataProvider')]
    public function testMcpOAuthRegistrationConfiguration(array $registration, bool $expectedEnabled, array $expectedClientArguments): void
    {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = self::PERSONAL_ACCESS_TOKEN_CONFIG;
        $config['mcp_oauth'] = ['registration' => $registration] + self::MCP_OAUTH_CONFIG;

        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);

        $configurationArguments = $this->configuration->getDefinition(McpOAuthConfiguration::class)->getArguments();
        self::assertSame($expectedEnabled, $configurationArguments['$registrationEnabled']);
        $clients = $configurationArguments['$registrationClients'];
        self::assertCount(count($expectedClientArguments), $clients);
        foreach ($clients as $index => $client) {
            self::assertInstanceOf(Definition::class, $client);
            self::assertSame(McpOAuthRegisteredClient::class, $client->getClass());
            self::assertSame($expectedClientArguments[$index], $client->getArguments());
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool, list<array<string, string|bool>>}>
     */
    public static function mcpOAuthRegistrationDataProvider(): iterable
    {
        yield 'enabled' => [['enabled' => true, 'clients' => [self::REGISTRATION_CLIENT]], true, [self::REGISTRATION_CLIENT_ARGUMENTS]];
        yield 'two clients with separate prefixes' => [
            [
                'enabled' => true,
                'clients' => [
                    self::REGISTRATION_CLIENT,
                    ['client_id' => self::OTHER_REGISTRATION_CLIENT_ID, 'redirect_uri_prefix' => self::OTHER_REGISTRATION_PREFIX] + self::REGISTRATION_CLIENT,
                ],
            ],
            true,
            [
                self::REGISTRATION_CLIENT_ARGUMENTS,
                [...self::REGISTRATION_CLIENT_ARGUMENTS, '$clientId' => self::OTHER_REGISTRATION_CLIENT_ID, '$redirectUriPrefix' => self::OTHER_REGISTRATION_PREFIX],
            ],
        ];
        yield 'disabled with the non-rotating client of its connections' => [
            ['enabled' => false, 'clients' => [['rotate_refresh_token' => false] + self::REGISTRATION_CLIENT]],
            false,
            [[...self::REGISTRATION_CLIENT_ARGUMENTS, '$rotateRefreshToken' => false]],
        ];
    }

    /**
     * @param array<string, mixed> $mcpOAuthConfig
     * @param array<string, mixed> $personalAccessTokenConfig
     * @param class-string<Throwable> $expectedException
     */
    #[DataProvider('invalidMcpOAuthConfigurationDataProvider')]
    public function testInvalidMcpOAuthConfiguration(
        array $mcpOAuthConfig,
        array $personalAccessTokenConfig,
        string $expectedException,
        string $expectedMessage,
    ): void {
        $this->configuration = new ContainerBuilder();
        $config = $this->getEmptyConfig();
        $config['personal_access_token'] = $personalAccessTokenConfig;
        $config['mcp_oauth'] = $mcpOAuthConfig;

        $this->expectException($expectedException);
        $this->expectExceptionMessage($expectedMessage);

        new AnzuSystemsAuthExtension()->load([$config], $this->configuration);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, class-string<Throwable>, string}>
     */
    public static function invalidMcpOAuthConfigurationDataProvider(): iterable
    {
        yield 'without personal access tokens' => [
            self::MCP_OAUTH_CONFIG,
            ['enabled' => false],
            InvalidArgumentException::class,
            '"personal_access_token" section to be enabled',
        ];
        foreach (['entity_class', 'issuer', 'resource_route', 'resource_name', 'consent_url', 'redis_service_id', 'rate_limiter'] as $option) {
            $config = self::MCP_OAUTH_CONFIG;
            unset($config[$option]);

            yield 'without ' . $option => [
                $config,
                self::PERSONAL_ACCESS_TOKEN_CONFIG,
                InvalidArgumentException::class,
                sprintf('"anzu_systems_auth.mcp_oauth.%s"', $option),
            ];
        }
        yield 'without allowed hosts' => [
            ['client_metadata' => ['allowed_hosts' => []]] + self::MCP_OAUTH_CONFIG,
            self::PERSONAL_ACCESS_TOKEN_CONFIG,
            InvalidArgumentException::class,
            '"anzu_systems_auth.mcp_oauth.client_metadata.allowed_hosts"',
        ];
        yield 'consent url without the request id placeholder' => [
            ['consent_url' => 'https://admin.example.com/consent'] + self::MCP_OAUTH_CONFIG,
            self::PERSONAL_ACCESS_TOKEN_CONFIG,
            InvalidConfigurationException::class,
            'has no request id placeholder',
        ];
        yield 'entity class of another kind' => [
            ['entity_class' => PersonalAccessToken::class] + self::MCP_OAUTH_CONFIG,
            self::PERSONAL_ACCESS_TOKEN_CONFIG,
            InvalidConfigurationException::class,
            'Invalid mcp_oauth entity_class',
        ];
        yield 'registration without clients' => [
            ['registration' => ['enabled' => true]] + self::MCP_OAUTH_CONFIG,
            self::PERSONAL_ACCESS_TOKEN_CONFIG,
            InvalidConfigurationException::class,
            'needs at least one client',
        ];
        foreach (['client_id', 'client_name', 'redirect_uri_prefix'] as $option) {
            $client = self::REGISTRATION_CLIENT;
            unset($client[$option]);

            yield 'registration client without ' . $option => [
                ['registration' => ['enabled' => true, 'clients' => [$client]]] + self::MCP_OAUTH_CONFIG,
                self::PERSONAL_ACCESS_TOKEN_CONFIG,
                InvalidConfigurationException::class,
                sprintf('"%s" under "anzu_systems_auth.mcp_oauth.registration.clients.0"', $option),
            ];
        }
        $invalidClients = [
            'client_id with a colon' => [['client_id' => 'example:app'], 'and no ":" or "/"'],
            'client_id with a slash' => [['client_id' => 'example/app'], 'and no ":" or "/"'],
            'client_id over its length limit' => [
                ['client_id' => str_repeat('a', AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH + 1)],
                sprintf('at most %d characters', AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH),
            ],
            'client_name over its length limit' => [
                ['client_name' => str_repeat('a', AbstractMcpOAuthGrant::CLIENT_NAME_MAX_LENGTH + 1)],
                sprintf('is longer than %d characters', AbstractMcpOAuthGrant::CLIENT_NAME_MAX_LENGTH),
            ],
            'http prefix' => [['redirect_uri_prefix' => 'http://redirect.example.com/r/app-'], 'must be https'],
            'prefix with a question mark' => [['redirect_uri_prefix' => 'https://redirect.example.com/r?app-'], 'must be https'],
            'prefix with a percent sign' => [['redirect_uri_prefix' => 'https://redirect.example.com/r%2Fapp-'], 'must be https'],
            'prefix without a slash after the host' => [['redirect_uri_prefix' => 'https://redirect.example.com'], 'must be https'],
        ];
        foreach ($invalidClients as $name => [$client, $expectedMessage]) {
            yield 'registration ' . $name => [
                ['registration' => ['enabled' => true, 'clients' => [$client + self::REGISTRATION_CLIENT]]] + self::MCP_OAUTH_CONFIG,
                self::PERSONAL_ACCESS_TOKEN_CONFIG,
                InvalidConfigurationException::class,
                $expectedMessage,
            ];
        }
        $invalidClientPairs = [
            'the same client_id' => [['redirect_uri_prefix' => self::OTHER_REGISTRATION_PREFIX], 'is used by more than one client'],
            'a prefix that starts with another one' => [
                ['client_id' => self::OTHER_REGISTRATION_CLIENT_ID, 'redirect_uri_prefix' => self::REGISTRATION_PREFIX . 'other-'],
                'starts with the prefix',
            ],
            'the same prefix' => [['client_id' => self::OTHER_REGISTRATION_CLIENT_ID], 'starts with the prefix'],
        ];
        foreach ($invalidClientPairs as $name => [$otherClient, $expectedMessage]) {
            yield 'registration clients with ' . $name => [
                ['registration' => ['clients' => [self::REGISTRATION_CLIENT, $otherClient + self::REGISTRATION_CLIENT]]] + self::MCP_OAUTH_CONFIG,
                self::PERSONAL_ACCESS_TOKEN_CONFIG,
                InvalidConfigurationException::class,
                $expectedMessage,
            ];
        }
    }

    public function testFullConfiguration(): void
    {
        $this->configuration = new ContainerBuilder();
        $loader = new AnzuSystemsAuthExtension();
        $config = $this->getFullConfig();
        $loader->load([$config], $this->configuration);

        $this->assertParameter('.example.com', 'anzu_systems.auth_bundle.cookie.domain');
        $this->assertParameter('lax', 'anzu_systems.auth_bundle.cookie.same_site');
        $this->assertParameter(true, 'anzu_systems.auth_bundle.cookie.secure');
        $this->assertParameter('anz_di', 'anzu_systems.auth_bundle.cookie.device_id_name');
        $this->assertParameter('anz_jp', 'anzu_systems.auth_bundle.cookie.jwt.payload_part_name');
        $this->assertParameter('anz_js', 'anzu_systems.auth_bundle.cookie.jwt.signature_part_name');
        $this->assertParameter('anz_js', 'anzu_systems.auth_bundle.cookie.jwt.signature_part_name');

        $this->assertParameter('anz_rt', 'anzu_systems.auth_bundle.cookie.refresh_token.name');
        $this->assertParameter(31_536_000, 'anzu_systems.auth_bundle.cookie.refresh_token.lifetime');
        $this->assertParameter('anz_rte', 'anzu_systems.auth_bundle.cookie.refresh_token.existence_name');

        $this->assertParameter('anz', 'anzu_systems.auth_bundle.jwt.audience');
        $this->assertParameter('ES256', 'anzu_systems.auth_bundle.jwt.algorithm');
        $this->assertParameter('foo_public_cert', 'anzu_systems.auth_bundle.jwt.public_cert');
        $this->assertParameter('foo_private_cert', 'anzu_systems.auth_bundle.jwt.private_cert');
        $this->assertParameter(3_600, 'anzu_systems.auth_bundle.jwt.lifetime');

        $this->assertHasDefinition(AuthenticationSuccessHandler::class);
        $this->assertHasDefinition(AuthenticationFailureHandler::class);
        $this->assertHasDefinition(GrantAccessOnResponseProcess::class);
        $this->assertHasDefinition(RefreshTokenProcess::class);
        $this->assertHasDefinition(LogoutListener::class);

        $this->assertHasDefinition(OAuth2Configuration::class);
        $oAuth2ConfigurationDefinition = $this->configuration->getDefinition(OAuth2Configuration::class);
        $oAuth2ConfArguments = $oAuth2ConfigurationDefinition->getArguments();
        self::assertSame('https://example.com/access-token-url', $oAuth2ConfArguments['$ssoAccessTokenUrl']);
        self::assertSame('https://example.com/authorize-url', $oAuth2ConfArguments['$ssoAuthorizeUrl']);
        self::assertSame('https://example.com/redirect-url', $oAuth2ConfArguments['$ssoRedirectUrl']);
        self::assertSame('https://example.com/user-info-url', $oAuth2ConfArguments['$ssoUserInfoUrl']);
        self::assertSame('AnzuSystems\AuthBundle\Model\SsoUserDto', $oAuth2ConfArguments['$ssoUserInfoClass']);
        self::assertSame('qux', $oAuth2ConfArguments['$ssoClientId']);
        self::assertSame('bar-secret', $oAuth2ConfArguments['$ssoClientSecret']);
        self::assertSame('qux-public-cert', $oAuth2ConfArguments['$ssoPublicCert']);
        self::assertSame(['email', 'profile'], $oAuth2ConfArguments['$ssoScopes']);
        self::assertSame(' ', $oAuth2ConfArguments['$ssoScopeDelimiter']);
        self::assertFalse($oAuth2ConfArguments['$considerAccessTokenAsJwt']);

        $this->assertHasDefinition(GrantAccessByOAuth2TokenProcess::class);
        $grantProcessDefinition = $this->configuration->getDefinition(GrantAccessByOAuth2TokenProcess::class);
        $grantProcessArguments = $grantProcessDefinition->getArguments();
        self::assertSame('sso_email', $grantProcessArguments['$authMethod']);

        self::assertSame('github.client', (string) $this->configuration->getDefinition(GithubSecretScanningClient::class)->getArgument('$httpClient'));
        self::assertSame('cache.shared', (string) $this->configuration->getDefinition(GithubSecretScanningKeyResolver::class)->getArgument('$cache'));
        self::assertSame(['ROLE_EXAMPLE_ADMIN'], $this->configuration->getDefinition(ApiAlertConnectionResolver::class)->getArgument('$protectedRoles'));
        $contextBuilder = $this->configuration->getDefinition(ApiAlertDetectionContextBuilder::class);
        self::assertSame(14, $contextBuilder->getArgument('$historyDays'));
        self::assertSame(3, $contextBuilder->getArgument('$learningDays'));
        self::assertSame('cache.api_alert_history', (string) $this->configuration->getDefinition(ApiAlertHistoryResolver::class)->getArgument('$cache'));
    }

    private function getEmptyConfig(): ?array
    {
        $yaml = <<<EOF
cookie:
    secure: true
jwt:
    public_cert: 'foo_public_cert'
    private_cert: 'foo_private_cert'
EOF;
        $parser = new Parser();

        return $parser->parse($yaml);
    }

    private function getFullConfig(): array
    {
        $yaml = <<<EOF
cookie:
    domain: .example.com
    same_site: lax
    secure: true
jwt:
    public_cert: 'foo_public_cert'
    private_cert: 'foo_private_cert'
authorization:
    enabled: true
    refresh_token:
      storage:
        redis:
          service_id: SharedTokenStorageRedis
    auth_redirect_default_url: 'https://example.com/redirect-url'
    auth_redirect_query_url_allowed_pattern: '.+'
    type: oauth2
    oauth2:
      user_repository_service_id: App\Repository\UserRepository
      authorize_url: 'https://example.com/authorize-url'
      user_info_url: 'https://example.com/user-info-url'
      user_info_by_email_url: 'https://example.com/user-info-by-email-url'
      state_token_salt: 'qux-quux'
      access_token_url: 'https://example.com/access-token-url'
      redirect_url: 'https://example.com/redirect-url'
      client_id: qux
      client_secret: 'bar-secret'
      public_cert: 'qux-public-cert'
      scopes:
        - email
        - profile
      scope_delimiter: ' '
      auth_method: sso_email
      consider_access_token_as_jwt: false
personal_access_token:
    entity_class: AnzuSystems\AuthBundle\Tests\Data\Entity\PersonalAccessToken
mcp_oauth:
    entity_class: AnzuSystems\AuthBundle\Tests\Data\Entity\McpOAuthGrant
    issuer: 'https://mcp.example.com'
    resource_route: _mcp_endpoint_example
    resource_name: Example
    consent_url: 'https://admin.example.com/consent/{requestId}'
    redis_service_id: AppRedis
    rate_limiter: limiter.mcp_oauth
    client_metadata:
      allowed_hosts:
        - client.example.com
    leaked_token:
      github:
        http_client: github.client
        cache_pool: cache.shared
api_alert:
    entity_class: AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlert
    rule_setting_entity_class: AnzuSystems\AuthBundle\Tests\Data\Entity\ApiAlertRuleSetting
    protected_roles:
      - ROLE_EXAMPLE_ADMIN
    history_days: 14
    learning_days: 3
    history_cache_pool: cache.api_alert_history
EOF;
        $parser = new Parser();

        return $parser->parse($yaml);
    }

    private function resolveReferencedServiceId(mixed $argument): ?string
    {
        if ($argument instanceof Reference) {
            return (string) $argument;
        }
        self::assertNull($argument);

        return null;
    }

    private function assertParameter($value, string $key): void
    {
        self::assertSame($value, $this->configuration->getParameter($key), sprintf('%s parameter is correct', $key));
    }

    private function assertHasDefinition(string $id): void
    {
        self::assertTrue(($this->configuration->hasDefinition($id) || $this->configuration->hasAlias($id)));
    }

    private function assertNotHasDefinition(string $id): void
    {
        self::assertFalse(($this->configuration->hasDefinition($id) || $this->configuration->hasAlias($id)));
    }
}
