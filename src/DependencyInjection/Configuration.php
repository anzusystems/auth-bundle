<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\DependencyInjection;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\OAuth2Configuration;
use AnzuSystems\AuthBundle\Domain\Process\OAuth2\GrantAccessByOAuth2TokenProcess;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Model\Enum\AuthType;
use AnzuSystems\AuthBundle\Model\Enum\JwtAlgorithm;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\SsoUserDto;
use Exception;
use InvalidArgumentException;
use Symfony\Component\Config\Definition\Builder\NodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\HttpFoundation\Cookie;

final class Configuration implements ConfigurationInterface
{
    /**
     * @throws Exception
     */
    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder('anzu_systems_auth');

        $treeBuilder->getRootNode()
            ->children()
                ->append($this->addCookieSection())
                ->append($this->addJwtSection())
                ->append($this->addAuthorizationSection())
                ->append($this->addPersonalAccessTokenSection())
                ->append($this->addMcpOAuthSection())
                ->append($this->addApiAlertSection())
            ->end()
        ;

        return $treeBuilder;
    }

    private function addApiAlertSection(): NodeDefinition
    {
        return new TreeBuilder('api_alert')->getRootNode()
            ->addDefaultsIfNotSet()
            ->canBeEnabled()
            ->children()
                ->scalarNode('entity_class')
                    ->defaultNull()
                    ->validate()
                        ->ifTrue(static fn (?string $entityClass): bool => is_string($entityClass) && false === is_a($entityClass, AbstractApiAlert::class, true))
                        ->thenInvalid('Invalid api_alert entity_class "%s".')
                    ->end()
                ->end()
                ->scalarNode('rule_setting_entity_class')
                    ->defaultNull()
                    ->validate()
                        ->ifTrue(static fn (?string $entityClass): bool => is_string($entityClass) && false === is_a($entityClass, AbstractApiAlertRuleSetting::class, true))
                        ->thenInvalid('Invalid api_alert rule_setting_entity_class "%s".')
                    ->end()
                ->end()
                ->arrayNode('protected_roles')
                    ->scalarPrototype()->end()
                    ->defaultValue([])
                ->end()
                ->integerNode('history_days')
                    ->min(7)
                    ->defaultValue(30)
                ->end()
                ->integerNode('learning_days')
                    ->min(0)
                    ->defaultValue(7)
                ->end()
                ->scalarNode('history_cache_pool')
                    ->defaultNull()
                    ->info('Cache pool that keeps the connection history before the detection window for one hour, shared by the runs of the command.')
                ->end()
            ->end()
            ->validate()
                ->ifTrue(static fn (array $config): bool => $config['enabled'] && $config['learning_days'] >= $config['history_days'])
                ->thenInvalid('api_alert.learning_days must be lower than api_alert.history_days.')
            ->end()
        ;
    }

    private function addPersonalAccessTokenSection(): NodeDefinition
    {
        return (new TreeBuilder('personal_access_token'))->getRootNode()
            ->addDefaultsIfNotSet()
            ->canBeEnabled()
            ->children()
                ->scalarNode('entity_class')
                    ->defaultNull()
                    ->validate()
                        ->ifTrue(static fn (?string $entityClass): bool => is_string($entityClass) && false === is_a($entityClass, AbstractPersonalAccessToken::class, true))
                        ->thenInvalid('Invalid personal_access_token entity_class "%s".')
                    ->end()
                ->end()
                // No enumNode, validate() or cannotBeEmpty(): an env placeholder reaches them as "" and would fail the
                // build of the container.
                ->scalarNode('token_hash_key')
                    ->defaultValue('')
                    ->info('Secret of at least 64 characters, the same for every process, e.g. %env(AUTH_TOKEN_HASH_KEY)%; checked when a token is created or verified.')
                ->end()
                ->scalarNode('token_format')
                    ->defaultValue(McpTokenFormat::Default->value)
                    ->info('old or new; checked when a token is created or verified.')
                ->end()
            ->end()
        ;
    }

    private function addMcpOAuthSection(): NodeDefinition
    {
        return new TreeBuilder('mcp_oauth')->getRootNode()
            ->addDefaultsIfNotSet()
            ->canBeEnabled()
            ->children()
                ->scalarNode('entity_class')
                    ->defaultNull()
                    ->validate()
                        ->ifTrue(static fn (?string $entityClass): bool => is_string($entityClass) && false === is_a(object_or_class: $entityClass, class: AbstractMcpOAuthGrant::class, allow_string: true))
                        ->thenInvalid('Invalid mcp_oauth entity_class "%s".')
                    ->end()
                ->end()
                ->scalarNode('issuer')
                    ->defaultNull()
                    ->info('Public URL of the host that serves MCP, e.g. https://mcp.example.com.')
                ->end()
                ->scalarNode('resource_route')
                    ->defaultNull()
                    ->info('Route name of the MCP endpoint; the resource is the issuer and the path of this route.')
                ->end()
                ->scalarNode('resource_name')
                    ->defaultNull()
                    ->info('Name of the protected resource shown by MCP clients.')
                ->end()
                ->scalarNode('consent_url')
                    ->defaultNull()
                    ->info(sprintf(
                        'URL of the consent page in the admin, with the placeholder "%s".',
                        McpOAuthConfiguration::CONSENT_URL_REQUEST_ID_PLACEHOLDER,
                    ))
                    ->validate()
                        ->ifTrue(static fn (?string $url): bool => is_string($url) && false === str_contains($url, McpOAuthConfiguration::CONSENT_URL_REQUEST_ID_PLACEHOLDER))
                        ->thenInvalid('The mcp_oauth consent_url "%s" has no request id placeholder.')
                    ->end()
                ->end()
                ->scalarNode('redis_service_id')
                    ->defaultNull()
                ->end()
                ->scalarNode('rate_limiter')
                    ->defaultNull()
                    ->info('Service id of a rate limiter factory, e.g. limiter.mcp_oauth; consumed per client IP by /oauth/authorize, /oauth/authorize/complete, /oauth/token and /oauth/register.')
                ->end()
                ->scalarNode('auth_failure_log_rate_limiter')
                    ->defaultNull()
                    ->info('Service id of a rate limiter factory, consumed per client IP by the API log records and info logs of refused tokens without a known connection or of a revoked or expired one. Without it they are not recorded.')
                ->end()
                ->scalarNode('auth_failure_log_connection_rate_limiter')
                    ->defaultNull()
                    ->info('Service id of a rate limiter factory, consumed per connection by the API log records and info logs of the other refused tokens of a known connection. Without it every one is recorded.')
                ->end()
                ->integerNode('access_token_lifetime')
                    ->defaultValue(3_600)
                    ->min(60)
                ->end()
                ->integerNode('refresh_token_lifetime')
                    ->defaultValue(2_592_000)
                    ->min(3_600)
                ->end()
                ->integerNode('grant_lifetime')
                    ->defaultValue(7_776_000)
                    ->min(3_600)
                ->end()
                ->arrayNode('client_metadata')
                    ->addDefaultsIfNotSet()
                    ->children()
                        // A variable node takes a list or an env placeholder such as env(csv:...), an array node only a list.
                        ->variableNode('allowed_hosts')
                            ->info('Exact hosts of client ID metadata documents, without subdomains.')
                            ->defaultValue([])
                        ->end()
                        ->scalarNode('cache_pool')
                            ->defaultValue('cache.app')
                            ->cannotBeEmpty()
                        ->end()
                        ->scalarNode('http_client')
                            ->defaultValue('http_client')
                            ->cannotBeEmpty()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('leaked_token')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->arrayNode('github')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->scalarNode('http_client')
                                    ->defaultValue('http_client')
                                    ->cannotBeEmpty()
                                ->end()
                                ->scalarNode('cache_pool')
                                    ->defaultValue('cache.app')
                                    ->cannotBeEmpty()
                                    ->info('A cache pool shared by all instances of the application, e.g. Redis. With a pool per instance every instance downloads the keys and together they use up the limit of GitHub.')
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('registration')
                    ->canBeEnabled()
                    ->validate()
                        ->ifTrue(static fn (array $registration): bool => $registration['enabled'] && empty($registration['clients']))
                        ->thenInvalid('The mcp_oauth registration needs at least one client in clients when it is enabled.')
                    ->end()
                    ->children()
                        ->arrayNode('clients')
                            ->validate()
                                ->always($this->assertUniqueRegistrationClientIds(...))
                            ->end()
                            ->validate()
                                ->always($this->assertSeparateRegistrationRedirectUriPrefixes(...))
                            ->end()
                            ->arrayPrototype()
                                ->children()
                                    ->scalarNode('client_id')
                                        ->isRequired()
                                        ->cannotBeEmpty()
                                        ->info('Fixed client_id returned by /oauth/register; not a URL.')
                                        ->validate()
                                            ->ifTrue(static fn (string $clientId): bool => false === McpOAuthConfiguration::isRegistrationClientIdValid($clientId))
                                            ->thenInvalid(sprintf('The mcp_oauth registration client_id "%%s" must have at most %d characters and no ":" or "/".', AbstractMcpOAuthGrant::CLIENT_ID_MAX_LENGTH))
                                        ->end()
                                    ->end()
                                    ->scalarNode('client_name')
                                        ->isRequired()
                                        ->cannotBeEmpty()
                                        ->info('Name shown on the consent page.')
                                        ->validate()
                                            ->ifTrue(static fn (string $clientName): bool => mb_strlen($clientName) > AbstractMcpOAuthGrant::CLIENT_NAME_MAX_LENGTH)
                                            ->thenInvalid(sprintf('The mcp_oauth registration client_name "%%s" is longer than %d characters.', AbstractMcpOAuthGrant::CLIENT_NAME_MAX_LENGTH))
                                        ->end()
                                    ->end()
                                    ->scalarNode('redirect_uri_prefix')
                                        ->isRequired()
                                        ->cannotBeEmpty()
                                        ->validate()
                                            ->ifTrue(static fn (string $prefix): bool => 1 !== preg_match(McpOAuthConfiguration::REGISTRATION_REDIRECT_URI_PREFIX_PATTERN, $prefix))
                                            ->thenInvalid('The mcp_oauth registration redirect URI prefix "%s" must be https, with a host, "/" right after it and a path of letters, digits and "._~/-".')
                                        ->end()
                                    ->end()
                                    ->booleanNode('rotate_refresh_token')
                                        ->defaultTrue()
                                        ->info('false keeps the refresh token on refresh, also with the registration disabled.')
                                    ->end()
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
            ->end()
        ;
    }

    /**
     * @param list<array{client_id: string}> $clients
     *
     * @return list<array{client_id: string}>
     */
    private function assertUniqueRegistrationClientIds(array $clients): array
    {
        $clientIds = array_column($clients, 'client_id');
        $duplicateClientId = array_diff_key($clientIds, array_unique($clientIds)) |> array_first(...);
        if (is_string($duplicateClientId)) {
            throw new InvalidArgumentException(sprintf('The mcp_oauth registration client_id "%s" is used by more than one client.', $duplicateClientId));
        }

        return $clients;
    }

    /**
     * @param list<array{redirect_uri_prefix: string}> $clients
     *
     * @return list<array{redirect_uri_prefix: string}>
     */
    private function assertSeparateRegistrationRedirectUriPrefixes(array $clients): array
    {
        $prefixes = array_column($clients, 'redirect_uri_prefix');
        foreach ($prefixes as $index => $prefix) {
            $longerPrefix = array_find(
                $prefixes,
                static fn (string $otherPrefix, int $otherIndex): bool => $otherIndex !== $index && str_starts_with($otherPrefix, $prefix),
            );
            if (is_string($longerPrefix)) {
                throw new InvalidArgumentException(sprintf(
                    'The mcp_oauth registration redirect URI prefix "%s" starts with the prefix "%s" of another client, so a redirect URI would match both.',
                    $longerPrefix,
                    $prefix,
                ));
            }
        }

        return $clients;
    }

    private function addCookieSection(): NodeDefinition
    {
        return (new TreeBuilder('cookie'))->getRootNode()
            ->isRequired()
            ->addDefaultsIfNotSet()
            ->children()
                ->scalarNode('domain')
                    ->defaultValue(null)
                    ->end()
                ->scalarNode('same_site')
                    ->defaultValue(Cookie::SAMESITE_STRICT)
                    ->info('SameSite attribute for cookies (lax, strict, none or null)')
                ->end()
                ->booleanNode('secure')
                    ->isRequired()
                    ->end()
                ->scalarNode('device_id_name')
                    ->defaultValue('anz_di')
                    ->end()
                ->arrayNode('jwt')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->scalarNode('payload_part_name')
                            ->defaultValue('anz_jp')
                            ->end()
                        ->scalarNode('signature_part_name')
                            ->defaultValue('anz_js')
                            ->end()
                    ->end()
                ->end()
                ->arrayNode('refresh_token')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->integerNode('lifetime')
                            ->defaultValue(31_536_000)
                            ->min(7_200)
                            ->end() // 1 year default
                        ->scalarNode('name')
                            ->defaultValue('anz_rt')
                            ->end()
                        ->scalarNode('existence_name')
                            ->defaultValue('anz_rte')
                            ->end()
                    ->end()
                ->end()
            ->end()
        ;
    }

    private function addJwtSection(): NodeDefinition
    {
        return (new TreeBuilder('jwt'))->getRootNode()
            ->isRequired()
            ->children()
                ->scalarNode('audience')
                    ->defaultValue('anz')
                    ->cannotBeEmpty()
                    ->end()
                ->enumNode('algorithm')
                    ->values(JwtAlgorithm::values())
                    ->defaultValue(JwtAlgorithm::Default->toString())
                ->end()
                ->scalarNode('public_cert')
                    ->isRequired()
                    ->cannotBeEmpty()
                    ->end()
                ->scalarNode('private_cert')
                    ->isRequired()
                    ->end()
                ->integerNode('lifetime')
                    ->defaultValue(3_600)
                    ->min(3_600)
                    ->end() // 1 hour
            ->end()
        ;
    }

    /**
     * @throws Exception
     */
    private function addAuthorizationSection(): NodeDefinition
    {
        return (new TreeBuilder('authorization'))->getRootNode()
            ->canBeEnabled()
            ->children()
                ->enumNode('type')
                    ->values(AuthType::values())
                    ->defaultValue(AuthType::Default->toString())
                    ->cannotBeEmpty()
                ->end()
                ->arrayNode('refresh_token')
                    ->children()
                        ->arrayNode('storage')
                            ->children()
                                ->arrayNode('redis')
                                    ->children()
                                        ->scalarNode('service_id')
                                            ->end()
                                    ->end()
                                ->end()
                                ->arrayNode('custom')
                                    ->children()
                                        ->scalarNode('service_id')
                                            ->end()
                                    ->end()
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->scalarNode('auth_redirect_default_url')
                    ->isRequired()
                    ->cannotBeEmpty()
                    ->end()
                ->scalarNode('auth_redirect_query_url_allowed_pattern')
                    ->isRequired()
                    ->cannotBeEmpty()
                    ->end()
                ->append($this->addOAuth2AuthorizationSection())
            ->end()
        ;
    }

    /**
     * @throws Exception
     */
    private function addOAuth2AuthorizationSection(): NodeDefinition
    {
        return (new TreeBuilder('oauth2'))->getRootNode()
            ->addDefaultsIfNotSet()
            ->children()
                ->scalarNode('user_repository_service_id')
                    ->defaultValue('')
                    ->end()
                ->scalarNode('state_token_salt')
                    ->defaultValue(bin2hex(random_bytes(32)))
                    ->end()
                ->booleanNode('state_token_enabled')
                    ->defaultTrue()
                    ->end()
                ->scalarNode('authorize_url')
                    ->defaultValue('')
                    ->end()
                ->scalarNode('access_token_url')
                    ->defaultValue('')
                    ->end()
                ->scalarNode('user_info_url')
                    ->defaultValue('')
                    ->info(sprintf(
                        'You can use placeholder "%s", which will be replaced with user identifier.',
                        OAuth2Configuration::SSO_USER_ID_PLACEHOLDER_URL,
                    ))
                ->end()
                ->scalarNode('user_info_by_email_url')
                    ->defaultValue('')
                    ->info(sprintf(
                        'You can use placeholder "%s", which will be replaced with user email.',
                        OAuth2Configuration::SSO_USER_ID_PLACEHOLDER_URL,
                    ))
                ->end()
                ->scalarNode('access_token_cache')
                    ->cannotBeEmpty()
                    ->defaultValue('cache.app')
                    ->info('A cache for storing access tokens.')
                ->end()
                ->scalarNode('user_info_class')
                    ->defaultValue(SsoUserDto::class)
                    ->info('Any replacement of the default value class, must extend it.')
                ->end()
                ->scalarNode('redirect_url')
                    ->defaultValue('')
                    ->end()
                ->scalarNode('client_id')
                    ->defaultValue('')
                    ->end()
                ->scalarNode('client_secret')
                    ->defaultValue('')
                    ->end()
                ->scalarNode('public_cert')
                    ->defaultValue('')
                    ->end()
                ->enumNode('scope_delimiter')
                    ->values([' ', ','])->defaultValue(',')->end()
                ->arrayNode('scopes')
                    ->scalarPrototype()
                    ->end()
                    ->end()
                ->booleanNode('consider_access_token_as_jwt')
                    ->defaultTrue()
                    ->end()
                ->enumNode('auth_method')
                    ->values([GrantAccessByOAuth2TokenProcess::AUTH_METHOD_SSO_ID, GrantAccessByOAuth2TokenProcess::AUTH_METHOD_SSO_EMAIL])
                    ->defaultValue(GrantAccessByOAuth2TokenProcess::AUTH_METHOD_SSO_ID)
                ->end()
            ->end()
        ;
    }
}
