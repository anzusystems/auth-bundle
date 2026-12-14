<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\DependencyInjection;

use AnzuSystems\AuthBundle\Command\ChangeApiTokenCommand;
use AnzuSystems\AuthBundle\Command\CreatePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\ListPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\NotifyExpiringMcpOAuthGrantsCommand;
use AnzuSystems\AuthBundle\Command\NotifyExpiringPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\RevokePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\UpdatePersonalAccessTokenToolsCommand;
use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Configuration\OAuth2Configuration;
use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\OAuth2AuthUserRepositoryInterface;
use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\RefreshTokenStorageInterface;
use AnzuSystems\AuthBundle\Controller\Api\JsonCredentialsAuthController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthAuthorizationRequestController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthGrantController;
use AnzuSystems\AuthBundle\Controller\Api\McpOAuthServerController;
use AnzuSystems\AuthBundle\Controller\Api\OAuth2AuthController;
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
use AnzuSystems\AuthBundle\Serializer\Handler\Handlers\JwtHandler;
use AnzuSystems\AuthBundle\Util\HttpUtil;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\AuthBundle\Util\StatelessTokenUtil;
use AnzuSystems\CommonBundle\DependencyInjection\AnzuSystemsCommonExtension;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Mcp\Security\McpConnectionProviderInterface;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolScopeProviderInterface;
use Doctrine\ORM\EntityManagerInterface;
use Exception;
use InvalidArgumentException;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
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
    private const array MCP_OAUTH_REGISTRATION_REQUIRED_STRING_OPTIONS = [
        'client_id',
        'client_name',
    ];
    private const string MCP_OAUTH_REGISTRATION_PREFIXES_OPTION = 'allowed_redirect_uri_prefixes';
    private const string MCP_OAUTH_REGISTRATION_REQUIRED_FORMAT = 'Required %s at path "anzu_systems_auth.mcp_oauth.registration.%s".';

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

        $this->loadPersonalAccessToken($container, $processedConfig['personal_access_token']);
        $this->loadMcpOAuth(
            container: $container,
            config: $processedConfig['mcp_oauth'],
            personalAccessTokenConfig: $processedConfig['personal_access_token'],
        );
    }

    private function loadPersonalAccessToken(ContainerBuilder $container, array $config): void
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
        if ($registration['enabled']) {
            $this->assertMcpOAuthRegistration($registration);
        }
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
            ->setArgument('$registrationClientId', (string) $registration['client_id'])
            ->setArgument('$registrationClientName', $registration['enabled'] ? (string) $registration['client_name'] : '')
            ->setArgument(
                '$registrationAllowedRedirectUriPrefixes',
                $registration['enabled'] ? array_values($registration[self::MCP_OAUTH_REGISTRATION_PREFIXES_OPTION]) : [],
            )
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
            ->register(McpOAuthRateLimiter::class)
            ->setAutowired(true)
            ->setArgument('$rateLimiterFactory', new Reference($config['rate_limiter']))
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
            NotifyExpiringMcpOAuthGrantsCommand::class,
        ] as $serviceClass) {
            $container
                ->register($serviceClass)
                ->setAutowired(true)
                ->setAutoconfigured(true)
            ;
        }
    }

    /**
     * @param array<string, mixed> $registration
     */
    private function assertMcpOAuthRegistration(array $registration): void
    {
        foreach (self::MCP_OAUTH_REGISTRATION_REQUIRED_STRING_OPTIONS as $option) {
            if (false === is_string($registration[$option]) || StringHelper::isEmpty($registration[$option])) {
                throw new InvalidArgumentException(sprintf(self::MCP_OAUTH_REGISTRATION_REQUIRED_FORMAT, $option, $option));
            }
        }
        if (empty($registration[self::MCP_OAUTH_REGISTRATION_PREFIXES_OPTION])) {
            throw new InvalidArgumentException(sprintf(
                self::MCP_OAUTH_REGISTRATION_REQUIRED_FORMAT,
                self::MCP_OAUTH_REGISTRATION_PREFIXES_OPTION,
                self::MCP_OAUTH_REGISTRATION_PREFIXES_OPTION,
            ));
        }
    }
}
