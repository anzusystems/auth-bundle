<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\DependencyInjection;

use AnzuSystems\AuthBundle\Attributes\AsApiAlertRule;
use AnzuSystems\AuthBundle\Command\ChangeApiTokenCommand;
use AnzuSystems\AuthBundle\Command\CreatePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\ListPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\NotifyExpiringMcpOAuthGrantsCommand;
use AnzuSystems\AuthBundle\Command\NotifyExpiringPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\RevokePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\UpdatePersonalAccessTokenToolsCommand;
use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Configuration\OAuth2Configuration;
use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\ApiAlertRuleInterface;
use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\OAuth2AuthUserRepositoryInterface;
use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\RefreshTokenStorageInterface;
use AnzuSystems\AuthBundle\Controller\Api\JsonCredentialsAuthController;
use AnzuSystems\AuthBundle\Controller\Api\McpLeakedTokenController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthAuthorizationRequestController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthGrantController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthServerController;
use AnzuSystems\AuthBundle\Controller\Api\OAuth2AuthController;
use AnzuSystems\AuthBundle\Controller\Api\PersonalAccessTokenController;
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
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleConfigProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Provider\ApiAlertRuleProvider;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertConnectionResolver;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Resolver\ApiAlertHistoryResolver;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Validator\Constraints\ApiAlertRuleUpdateValidValidator;
use AnzuSystems\AuthBundle\Domain\McpConnection\Checker\McpTokenFailureLogChecker;
use AnzuSystems\AuthBundle\Domain\McpConnection\Facade\McpConnectionEventFacade;
use AnzuSystems\AuthBundle\Domain\McpConnection\Resolver\McpTokenCredentialResolver;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Facade\McpLeakedTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Factory\McpLeakedTokenReportFactory;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Factory\McpLeakedTokenResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\HttpClient\GithubSecretScanningClient;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\GithubSecretScanningKeyResolver;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\McpLeakedTokenCredentialResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\Handler\McpOAuthRequestDecidedExceptionHandler;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthAuthorizationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthClientRegistrationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthGrantFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthParametersFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthRedirectUrlFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\HttpClient\McpOAuthClientMetadataClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Manager\McpOAuthGrantManager;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Mapper\McpOAuthAuthorizationRequestAdmMapper;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Notification\NoopMcpOAuthGrantNotifier;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Resolver\McpOAuthClientResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthUsedRefreshTokenStore;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Manager\PersonalAccessTokenManager;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Notification\NoopPersonalAccessTokenExpiryNotifier;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\Constraints\PersonalAccessTokenToolsValidator;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Domain\Process\OAuth2\GrantAccessByOAuth2TokenProcess;
use AnzuSystems\AuthBundle\Domain\Process\OAuth2\ValidateOAuth2AccessTokenProcess;
use AnzuSystems\AuthBundle\HttpClient\OAuth2HttpClient;
use AnzuSystems\AuthBundle\Model\Enum\AuthType;
use AnzuSystems\AuthBundle\RefreshTokenStorage\RedisRefreshTokenStorage;
use AnzuSystems\AuthBundle\Security\Authentication\McpOAuthAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Security\McpConnectionProvider;
use AnzuSystems\AuthBundle\Security\PersonalAccessTokenToolScopeProvider;
use AnzuSystems\AuthBundle\Security\Voter\McpVoter;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonThresholdHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertComparisonValueHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\ApiAlertEvidenceHandler;
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\JwtHandler;
use AnzuSystems\AuthBundle\Util\HttpUtil;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\AuthBundle\Util\StatelessTokenUtil;
use AnzuSystems\CommonBundle\DependencyInjection\AnzuSystemsCommonExtension;
use AnzuSystems\CommonBundle\Domain\ApiUsage\ApiUsageAnomalyDetectorInterface;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnectionProviderInterface;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScopeProviderInterface;
use Doctrine\ORM\EntityManagerInterface;
use Exception;
use InvalidArgumentException;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class AnzuSystemsAuthExtension extends Extension
{
    private const array MCP_OAUTH_REQUIRED_OPTIONS = [
        'entity_class',
        'issuer',
        'resource_route',
        'resource_name',
        'consent_url',
        'redis_service_id',
        'rate_limiter',
    ];

    /**
     * @throws Exception
     */
    public function load(array $configs, ContainerBuilder $container): void
    {
        $processedConfig = $this->processConfiguration(new Configuration(), $configs);

        $cookieSection = $processedConfig['cookie'];
        $container->setParameter('anzu_systems.auth_bundle.cookie.domain', $cookieSection['domain']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.same_site', $cookieSection['same_site']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.secure', $cookieSection['secure']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.device_id_name', $cookieSection['device_id_name']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.jwt.payload_part_name', $cookieSection['jwt']['payload_part_name']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.jwt.signature_part_name', $cookieSection['jwt']['signature_part_name']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.refresh_token.name', $cookieSection['refresh_token']['name']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.refresh_token.lifetime', $cookieSection['refresh_token']['lifetime']);
        $container->setParameter('anzu_systems.auth_bundle.cookie.refresh_token.existence_name', $cookieSection['refresh_token']['existence_name']);

        $jwtSection = $processedConfig['jwt'];
        $container->setParameter('anzu_systems.auth_bundle.jwt.audience', $jwtSection['audience']);
        $container->setParameter('anzu_systems.auth_bundle.jwt.algorithm', $jwtSection['algorithm']);
        $container->setParameter('anzu_systems.auth_bundle.jwt.public_cert', $jwtSection['public_cert']);
        $container->setParameter('anzu_systems.auth_bundle.jwt.private_cert', $jwtSection['private_cert'] ?? '');
        $container->setParameter('anzu_systems.auth_bundle.jwt.lifetime', $jwtSection['lifetime']);

        $loader = new PhpFileLoader($container, new FileLocator(__DIR__ . '/../Resources/config'));
        $loader->load('services.php');

        $authorizationSection = $processedConfig['authorization'];
        if ($authorizationSection['enabled']) {
            $container
                ->getDefinition(HttpUtil::class)
                ->replaceArgument('$authRedirectDefaultUrl', $authorizationSection['auth_redirect_default_url'])
                ->replaceArgument('$authRedirectQueryUrlAllowedPattern', $authorizationSection['auth_redirect_query_url_allowed_pattern'])
            ;

            $loader->load('authorization.php');

            $redisServiceId = $authorizationSection['refresh_token']['storage']['redis']['service_id'] ?? null;
            $customServiceId = $authorizationSection['refresh_token']['storage']['custom']['service_id'] ?? null;
            if (empty($redisServiceId) && empty($customServiceId)) {
                throw new InvalidArgumentException('Required service_id at path "anzu_systems_auth.authorization.refresh_token.storage.(redis|custom).service_id".');
            }

            if ($redisServiceId) {
                $container
                    ->register(RedisRefreshTokenStorage::class)
                    ->setArgument('$storageRedis', new Reference($authorizationSection['refresh_token']['storage']['redis']['service_id']))
                    ->setAutowired(true)
                    ->setAutoconfigured(true)
                ;
                $container->setAlias(RefreshTokenStorageInterface::class, RedisRefreshTokenStorage::class);
            }

            if ($customServiceId) {
                $container->setAlias(RefreshTokenStorageInterface::class, $customServiceId);
            }

            $authorizationType = AuthType::from($authorizationSection['type']);
            if ($authorizationType->is(AuthType::OAuth2)) {
                $oauth2Section = $authorizationSection['oauth2'];
                $container
                    ->register(OAuth2Configuration::class)
                    ->setArgument('$ssoAccessTokenUrl', $oauth2Section['access_token_url'])
                    ->setArgument('$ssoAuthorizeUrl', $oauth2Section['authorize_url'])
                    ->setArgument('$ssoRedirectUrl', $oauth2Section['redirect_url'])
                    ->setArgument('$ssoUserInfoUrl', $oauth2Section['user_info_url'])
                    ->setArgument('$ssoUserInfoByEmailUrl', $oauth2Section['user_info_by_email_url'])
                    ->setArgument('$ssoUserInfoClass', $oauth2Section['user_info_class'])
                    ->setArgument('$ssoClientId', $oauth2Section['client_id'])
                    ->setArgument('$ssoClientSecret', $oauth2Section['client_secret'])
                    ->setArgument('$ssoPublicCert', $oauth2Section['public_cert'])
                    ->setArgument('$ssoScopes', $oauth2Section['scopes'])
                    ->setArgument('$ssoScopeDelimiter', $oauth2Section['scope_delimiter'])
                    ->setArgument('$considerAccessTokenAsJwt', $oauth2Section['consider_access_token_as_jwt'])
                    ->setArgument('$accessTokenCachePool', new Reference($oauth2Section['access_token_cache']))
                ;

                $container
                    ->setAlias(OAuth2AuthUserRepositoryInterface::class, $oauth2Section['user_repository_service_id']);

                $container
                    ->register(ValidateOAuth2AccessTokenProcess::class)
                    ->setAutowired(true)
                    ->setAutoconfigured(true)
                ;

                $container
                    ->register(GrantAccessByOAuth2TokenProcess::class)
                    ->setAutowired(true)
                    ->setAutoconfigured(true)
                    ->setArgument('$authMethod', $oauth2Section['auth_method'])
                ;

                $container
                    ->register(OAuth2AuthController::class)
                    ->setAutowired(true)
                    ->setAutoconfigured(true)
                ;

                $container
                    ->register(StatelessTokenUtil::class)
                    ->setArgument('$statelessTokenSalt', $oauth2Section['state_token_salt'])
                    ->setArgument('$enabled', $oauth2Section['state_token_enabled'])
                ;

                $container
                    ->register(OAuth2HttpClient::class)
                    ->setAutowired(true)
                ;

                $container
                    ->register(JwtHandler::class)
                    ->setAutowired(true)
                    ->setAutoconfigured(true)
                ;
            }
            if ($authorizationType->is(AuthType::JsonCredentials)) {
                $container
                    ->register(JsonCredentialsAuthController::class)
                    ->setAutowired(true)
                    ->setAutoconfigured(true)
                ;
            }
        }

        if (interface_exists(EntityManagerInterface::class)) {
            $container
                ->register(ChangeApiTokenCommand::class)
                ->setAutowired(true)
                ->setAutoconfigured(true)
            ;
        }

        $this->loadPersonalAccessToken(
            container: $container,
            config: $processedConfig['personal_access_token'],
            apiAlertEnabled: $processedConfig['api_alert']['enabled'],
        );
        $this->loadMcpOAuth(
            container: $container,
            config: $processedConfig['mcp_oauth'],
            personalAccessTokenConfig: $processedConfig['personal_access_token'],
        );
        $this->loadApiAlert(
            container: $container,
            config: $processedConfig['api_alert'],
            personalAccessTokenConfig: $processedConfig['personal_access_token'],
            mcpOAuthEnabled: $processedConfig['mcp_oauth']['enabled'],
        );
    }

    private function loadPersonalAccessToken(ContainerBuilder $container, array $config, bool $apiAlertEnabled): void
    {
        if (false === $config['enabled']) {
            return;
        }
        if (false === interface_exists(EntityManagerInterface::class)) {
            throw new InvalidArgumentException('The "personal_access_token" config section requires the "doctrine/orm" package.');
        }
        $entityClass = $config['entity_class'];
        if (false === is_string($entityClass)) {
            throw new InvalidArgumentException('Required entity_class at path "anzu_systems_auth.personal_access_token.entity_class".');
        }

        $container
            ->register(PersonalAccessTokenRepository::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$entityClass', $entityClass)
        ;

        $container
            ->register(McpTokenConfiguration::class)
            ->setArgument('$configuredTokenHashKey', $config['token_hash_key'])
            ->setArgument('$configuredTokenFormat', $config['token_format'])
        ;

        $container
            ->register(McpTokenUtil::class)
            ->setAutowired(true)
        ;

        $container
            ->register(PersonalAccessTokenManager::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
        ;

        $container
            ->register(McpConnectionEventFacade::class)
            ->setAutowired(true)
            ->setArgument('$alertRevocationFacade', $apiAlertEnabled ? new Reference(ApiAlertRevocationFacade::class) : null)
        ;

        $container
            ->register(McpTokenFailureLogChecker::class)
            ->setAutowired(true)
        ;

        $container
            ->register(McpTokenCredentialResolver::class)
            ->setAutowired(true)
            ->setArgument('$grantRepository', null)
            ->setArgument('$accessTokenStore', null)
        ;

        $container
            ->register(PersonalAccessTokenFacade::class)
            ->setAutowired(true)
            ->setArgument('$entityClass', $entityClass)
        ;

        $container
            ->register(PersonalAccessTokenToolResolver::class)
            ->setAutowired(true)
        ;

        $container
            ->register(PersonalAccessTokenToolsValidator::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
        ;

        $container
            ->register(PersonalAccessTokenGrantableToolsValidator::class)
        ;

        $container
            ->register(NoopPersonalAccessTokenExpiryNotifier::class)
        ;
        $container->setAlias(PersonalAccessTokenExpiryNotifierInterface::class, NoopPersonalAccessTokenExpiryNotifier::class);

        $container
            ->register(PersonalAccessTokenAuthenticator::class)
            ->setAutowired(true)
        ;

        $container
            ->register(PersonalAccessTokenToolScopeProvider::class)
            ->setAutowired(true)
        ;
        $container->setAlias(McpToolScopeProviderInterface::class, PersonalAccessTokenToolScopeProvider::class);

        $container
            ->register(McpConnectionProvider::class)
            ->setAutowired(true)
        ;
        $container->setAlias(McpConnectionProviderInterface::class, McpConnectionProvider::class);

        $container
            ->register(CreatePersonalAccessTokenCommand::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$userEntityClass', '%' . AnzuSystemsCommonExtension::USER_ENTITY_CLASS_PARAM . '%')
        ;

        $container
            ->register(ListPersonalAccessTokensCommand::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$userEntityClass', '%' . AnzuSystemsCommonExtension::USER_ENTITY_CLASS_PARAM . '%')
        ;

        $container
            ->register(RevokePersonalAccessTokenCommand::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
        ;

        $container
            ->register(UpdatePersonalAccessTokenToolsCommand::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
        ;

        $container
            ->register(NotifyExpiringPersonalAccessTokensCommand::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
        ;
    }

    private function loadMcpOAuth(ContainerBuilder $container, array $config, array $personalAccessTokenConfig): void
    {
        if (false === $config['enabled']) {
            return;
        }
        if (false === $personalAccessTokenConfig['enabled']) {
            throw new InvalidArgumentException('The "mcp_oauth" config section requires the "personal_access_token" section to be enabled.');
        }
        if (false === class_exists(TwigBundle::class)) {
            throw new InvalidArgumentException('The "mcp_oauth" config section requires the "symfony/twig-bundle" package.');
        }
        if (false === class_exists(HttpClient::class)) {
            throw new InvalidArgumentException('The "mcp_oauth" config section requires the "symfony/http-client" package.');
        }
        if (false === interface_exists(RateLimiterFactoryInterface::class)) {
            throw new InvalidArgumentException('The "mcp_oauth" config section requires the "symfony/rate-limiter" package.');
        }
        foreach (self::MCP_OAUTH_REQUIRED_OPTIONS as $option) {
            if (false === is_string($config[$option]) || StringHelper::isEmpty($config[$option])) {
                throw new InvalidArgumentException(sprintf('Required %s at path "anzu_systems_auth.mcp_oauth.%s".', $option, $option));
            }
        }
        $allowedClientHosts = $config['client_metadata']['allowed_hosts'];
        // An env placeholder (env(csv:...)) is resolved only at runtime, McpOAuthConfiguration checks it then.
        if (is_array($allowedClientHosts)) {
            McpOAuthConfiguration::assertAllowedClientHosts($allowedClientHosts);
            $allowedClientHosts = array_values($allowedClientHosts);
        }
        $registration = $config['registration'];
        $entityClass = $config['entity_class'];

        $container
            ->register(McpOAuthConfiguration::class)
            ->setArgument('$issuer', $config['issuer'])
            ->setArgument('$resourceRoute', $config['resource_route'])
            ->setArgument('$resourceName', $config['resource_name'])
            ->setArgument('$consentUrl', $config['consent_url'])
            ->setArgument('$accessTokenLifetime', $config['access_token_lifetime'])
            ->setArgument('$refreshTokenLifetime', $config['refresh_token_lifetime'])
            ->setArgument('$grantLifetime', $config['grant_lifetime'])
            ->setArgument('$allowedClientHosts', $allowedClientHosts)
            ->setArgument('$registrationEnabled', $registration['enabled'])
            ->setArgument('$registrationClients', array_map(
                static fn (array $client): Definition => new Definition(McpOAuthRegisteredClient::class, [
                    '$clientId' => $client['client_id'],
                    '$clientName' => $client['client_name'],
                    '$redirectUriPrefix' => $client['redirect_uri_prefix'],
                    '$rotateRefreshToken' => $client['rotate_refresh_token'],
                ]),
                array_values($registration['clients']),
            ))
        ;

        $container
            ->register(McpOAuthGrantRepository::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$entityClass', $entityClass)
        ;

        $container
            ->register(McpOAuthGrantManager::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
        ;

        $container
            ->register(McpOAuthGrantFactory::class)
            ->setAutowired(true)
            ->setArgument('$entityClass', $entityClass)
        ;

        foreach ([McpOAuthSecretFactory::class, McpOAuthParametersFactory::class] as $serviceClass) {
            $container->register($serviceClass);
        }

        foreach ([
            McpOAuthRedirectUriChecker::class,
            McpOAuthRedirectUrlFactory::class,
            McpOAuthResponseFactory::class,
            McpOAuthServerMetadataProvider::class,
            McpOAuthAuthorizationRequestAdmMapper::class,
            McpOAuthAuthorizationFacade::class,
            McpOAuthGrantFacade::class,
            McpOAuthClientRegistrationFacade::class,
            McpOAuthAccessTokenAuthenticator::class,
            McpLeakedTokenFacade::class,
            McpLeakedTokenReportFactory::class,
            McpLeakedTokenResponseFactory::class,
            McpLeakedTokenCredentialResolver::class,
            GithubSecretScanningSignatureChecker::class,
        ] as $serviceClass) {
            $container
                ->register($serviceClass)
                ->setAutowired(true)
            ;
        }

        $container
            ->register(McpOAuthClientMetadataClient::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$httpClient', new Reference($config['client_metadata']['http_client']))
        ;

        $container
            ->getDefinition(McpTokenCredentialResolver::class)
            ->setArgument('$grantRepository', new Reference(McpOAuthGrantRepository::class))
            ->setArgument('$accessTokenStore', new Reference(McpOAuthAccessTokenStore::class))
        ;

        $container
            ->register(McpOAuthRateLimiter::class)
            ->setAutowired(true)
            ->setArgument('$rateLimiterFactory', new Reference($config['rate_limiter']))
        ;

        $container
            ->register(GithubSecretScanningClient::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$httpClient', new Reference($config['leaked_token']['github']['http_client']))
        ;

        $container
            ->register(GithubSecretScanningKeyResolver::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$cache', new Reference($config['leaked_token']['github']['cache_pool']))
        ;

        $container
            ->register(McpOAuthClientResolver::class)
            ->setAutowired(true)
            ->setArgument('$cache', new Reference($config['client_metadata']['cache_pool']))
        ;

        foreach ([
            McpOAuthAuthorizationRequestStore::class,
            McpOAuthCodeStore::class,
            McpOAuthAccessTokenStore::class,
            McpOAuthUsedRefreshTokenStore::class,
        ] as $storeClass) {
            $container
                ->register($storeClass)
                ->setAutowired(true)
                ->setAutoconfigured(true)
                ->setArgument('$redis', new Reference($config['redis_service_id']))
            ;
        }

        $container
            ->register(NoopMcpOAuthGrantNotifier::class)
        ;
        $container->setAlias(McpOAuthGrantNotifierInterface::class, NoopMcpOAuthGrantNotifier::class);

        $container
            ->register(McpOAuthTokenFacade::class)
            ->setAutowired(true)
            ->setArgument('$userEntityClass', '%' . AnzuSystemsCommonExtension::USER_ENTITY_CLASS_PARAM . '%')
        ;

        foreach ([
            McpVoter::class,
            McpOAuthRequestDecidedExceptionHandler::class,
            McpOAuthServerController::class,
            McpOAuthAuthorizationRequestController::class,
            McpOAuthGrantController::class,
            PersonalAccessTokenController::class,
            McpLeakedTokenController::class,
            NotifyExpiringMcpOAuthGrantsCommand::class,
        ] as $serviceClass) {
            $container
                ->register($serviceClass)
                ->setAutowired(true)
                ->setAutoconfigured(true)
            ;
        }
    }

    private function loadApiAlert(ContainerBuilder $container, array $config, array $personalAccessTokenConfig, bool $mcpOAuthEnabled): void
    {
        if (false === $config['enabled']) {
            return;
        }
        if (false === $personalAccessTokenConfig['enabled']) {
            throw new InvalidArgumentException('The "api_alert" config section requires the "personal_access_token" section to be enabled.');
        }
        foreach (['entity_class', 'rule_setting_entity_class'] as $option) {
            if (false === is_string($config[$option])) {
                throw new InvalidArgumentException(sprintf('Required %s at path "anzu_systems_auth.api_alert.%s".', $option, $option));
            }
        }
        $userEntityClass = '%' . AnzuSystemsCommonExtension::USER_ENTITY_CLASS_PARAM . '%';
        $grantRepository = $mcpOAuthEnabled ? new Reference(McpOAuthGrantRepository::class) : null;

        $container
            ->registerForAutoconfiguration(ApiAlertRuleInterface::class)
            ->addTag(ApiAlertRuleProvider::RULE_TAG)
        ;
        $container->registerAttributeForAutoconfiguration(
            AsApiAlertRule::class,
            static function (ChildDefinition $definition, AsApiAlertRule $attribute): void {
                $definition->addTag(ApiAlertRuleProvider::RULE_TAG, [ApiAlertRuleProvider::RULE_TAG_CHANNEL => $attribute->channel->value]);
            },
        );

        $container
            ->register(ApiAlertRepository::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$entityClass', $config['entity_class'])
        ;

        $container
            ->register(ApiAlertRuleSettingRepository::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$entityClass', $config['rule_setting_entity_class'])
        ;

        $container
            ->register(ApiAlertFactory::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$entityClass', $config['entity_class'])
            ->setArgument('$userEntityClass', $userEntityClass)
            ->setArgument('$historyDays', $config['history_days'])
        ;

        $container
            ->register(ApiAlertRuleSettingManager::class)
            ->setAutowired(true)
            ->setAutoconfigured(true)
            ->setArgument('$entityClass', $config['rule_setting_entity_class'])
        ;

        $container
            ->register(ApiAlertRuleProvider::class)
        ;

        $container
            ->register(ApiAlertConnectionResolver::class)
            ->setAutowired(true)
            ->setArgument('$grantRepository', $grantRepository)
            ->setArgument('$protectedRoles', array_values($config['protected_roles']))
        ;

        $container
            ->register(ApiAlertConnectionFacade::class)
            ->setAutowired(true)
            ->setArgument('$grantFacade', $mcpOAuthEnabled ? new Reference(McpOAuthGrantFacade::class) : null)
            ->setArgument('$grantRepository', $grantRepository)
        ;

        $container
            ->register(ApiAlertDetectionContextBuilder::class)
            ->setAutowired(true)
            ->setArgument('$historyDays', $config['history_days'])
            ->setArgument('$learningDays', $config['learning_days'])
        ;

        $container
            ->register(ApiAlertHistoryResolver::class)
            ->setAutowired(true)
            ->setArgument('$cache', $this->createOptionalReference($config['history_cache_pool']))
        ;

        $container
            ->register(ApiAlertRevocationFacade::class)
            ->setAutowired(true)
            ->setArgument('$userEntityClass', $userEntityClass)
        ;

        $container
            ->register(NoopApiAlertNotifier::class)
        ;
        $container->setAlias(ApiAlertNotifierInterface::class, NoopApiAlertNotifier::class);

        foreach ([
            ApiAlertManager::class,
            ApiAlertRuleConfigFactory::class,
            ApiAlertRuleConfigProvider::class,
            ApiAlertRuleDtoFactory::class,
            ApiAlertWindowHourFactory::class,
            ApiAlertNotificationFacade::class,
            ApiAlertDetectionFacade::class,
            ApiAlertFacade::class,
            ApiAlertRuleFacade::class,
        ] as $serviceClass) {
            $container
                ->register($serviceClass)
                ->setAutowired(true)
                ->setAutoconfigured(true)
            ;
        }
        $container->setAlias(ApiUsageAnomalyDetectorInterface::class, ApiAlertDetectionFacade::class);

        foreach ([
            ApiAlertRuleUpdateValidValidator::class,
            ApiAlertComparisonValueHandler::class,
            ApiAlertComparisonThresholdHandler::class,
            ApiAlertEvidenceHandler::class,
        ] as $serviceClass) {
            $container
                ->register($serviceClass)
                ->setAutowired(true)
                ->setAutoconfigured(true)
            ;
        }
    }

    private function createOptionalReference(?string $serviceId): ?Reference
    {
        if (null === $serviceId) {
            return null;
        }

        return new Reference($serviceId);
    }
}
