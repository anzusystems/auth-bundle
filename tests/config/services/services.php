<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AnzuSystems\AuthBundle\Contracts\ApiAlertNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\McpOAuthGrantNotifierInterface;
use AnzuSystems\AuthBundle\Contracts\PersonalAccessTokenExpiryNotifierInterface;
use AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator;
use AnzuSystems\AuthBundle\Tests\AnzuTestKernel;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\RecordingApiAlertNotifier;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestLeakRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestNewCountryRule;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestRevocationRule;
use AnzuSystems\AuthBundle\Tests\Data\Controller\McpEndpointController;
use AnzuSystems\AuthBundle\Tests\Data\Event\FailingFlushListener;
use AnzuSystems\AuthBundle\Tests\Data\Event\PersonalAccessTokenLoadListener;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\GithubSecretScanningMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingMcpOAuthGrantNotifier;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\RecordingPersonalAccessTokenExpiryNotifier;
use AnzuSystems\AuthBundle\Tests\Data\RefreshTokenStorage\InMemoryRefreshTokenStorage;
use AnzuSystems\AuthBundle\Tests\Data\Repository\UserRepository;
use AnzuSystems\AuthBundle\Tests\Data\Security\ExampleToolVoter;
use AnzuSystems\CommonBundle\AnzuSystemsCommonBundle;
use AnzuSystems\CommonBundle\Mcp\McpToolDefinitions;
use AnzuSystems\CommonBundle\Mcp\Model\McpToolDefinition;
use AnzuSystems\CommonBundle\Mcp\Security\McpHostChecker;
use AnzuSystems\CommonBundle\Mcp\Security\McpToolAccessChecker;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ManagerRegistry;
use Redis;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Contracts\HttpClient\HttpClientInterface;

return static function (ContainerConfigurator $configurator): void {
    // env(csv:...) keeps the space after a comma and the capital letters, so the web client checks that the allowed
    // hosts are trimmed and compared in lower case.
    $configurator->parameters()
        ->set(
            'env(' . McpOAuthTestConfiguration::ALLOWED_HOSTS_ENV . ')',
            implode(', ', [
                McpOAuthClientMetadataMockClientCallback::CLIENT_HOST,
                strtoupper(McpOAuthClientMetadataMockClientCallback::WEB_CLIENT_HOST),
            ]),
        )
    ;

    $services = $configurator->services();

    $services->set('TestRedis', Redis::class)
        ->call('connect', [env('REDIS_HOST')])
        ->call('setOption', [Redis::OPT_PREFIX, McpOAuthTestConfiguration::REDIS_PREFIX])
        ->public()
    ;

    $services->set(McpOAuthTestConfiguration::REDIS_SERVICE_ID, Redis::class)
        ->call('connect', [env('REDIS_HOST')])
        ->call('setOption', [Redis::OPT_PREFIX, McpOAuthTestConfiguration::REDIS_PREFIX])
    ;

    // The common-bundle mcp section is disabled in the tests, so its host checker is defined here.
    $services->set(McpHostChecker::class)
        ->arg('$allowedHosts', [McpOAuthTestConfiguration::MCP_HOST])
    ;

    // A framework array pool is cleared by kernel.reset before every request, a filesystem pool keeps the previous run.
    $services->set(McpOAuthTestConfiguration::CLIENT_METADATA_CACHE_POOL, ArrayAdapter::class)
        ->public()
    ;

    // One authorization flow takes three requests, so the limit lets every test through and a test exhausts it itself.
    // The in-memory storage lives as long as the kernel of one test and has no kernel.reset tag.
    $services->set(McpOAuthTestConfiguration::RATE_LIMITER_SERVICE_ID, RateLimiterFactory::class)
        ->arg('$config', [
            'id' => McpOAuthTestConfiguration::RATE_LIMITER_SERVICE_ID,
            'policy' => 'fixed_window',
            'limit' => McpOAuthTestConfiguration::RATE_LIMIT,
            'interval' => '1 hour',
        ])
        ->arg('$storage', inline_service(InMemoryStorage::class))
        ->public()
    ;

    $services->set(McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMITER_SERVICE_ID, RateLimiterFactory::class)
        ->arg('$config', [
            'id' => McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMITER_SERVICE_ID,
            'policy' => 'fixed_window',
            'limit' => McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMIT,
            'interval' => '1 hour',
        ])
        ->arg('$storage', inline_service(InMemoryStorage::class))
        ->public()
    ;

    foreach ([McpOAuthTestConfiguration::GITHUB_KEYS_CACHE_POOL, McpOAuthTestConfiguration::API_ALERT_HISTORY_CACHE_POOL] as $cachePool) {
        $services->set($cachePool, ArrayAdapter::class)
            ->public()
        ;
    }

    $services->set(GithubSecretScanningMockClientCallback::class)
        ->public()
    ;
    $services->set(McpOAuthTestConfiguration::GITHUB_KEYS_HTTP_CLIENT, MockHttpClient::class)
        ->arg('$responseFactory', service(GithubSecretScanningMockClientCallback::class))
        ->public()
    ;

    foreach ([
        TestCallVolumeRule::class,
        TestNewCountryRule::class,
        TestRevocationRule::class,
        TestLeakRevocationRule::class,
        FailingFlushListener::class,
        PersonalAccessTokenLoadListener::class,
    ] as $serviceClass) {
        $services->set($serviceClass)
            ->autowire()
            ->autoconfigure()
            ->public()
        ;
    }

    $services->set(McpOAuthClientMetadataMockClientCallback::class)
        ->public()
    ;
    $services->set(McpOAuthTestConfiguration::CLIENT_METADATA_HTTP_CLIENT, MockHttpClient::class)
        ->arg('$responseFactory', service(McpOAuthClientMetadataMockClientCallback::class))
        ->public()
    ;

    $services->set(RecordingMcpOAuthGrantNotifier::class)
        ->public()
    ;
    $services->alias(McpOAuthGrantNotifierInterface::class, RecordingMcpOAuthGrantNotifier::class);

    $services->set(RecordingPersonalAccessTokenExpiryNotifier::class)
        ->public()
    ;
    $services->alias(PersonalAccessTokenExpiryNotifierInterface::class, RecordingPersonalAccessTokenExpiryNotifier::class);

    $services->set(RecordingApiAlertNotifier::class)
        ->autoconfigure()
        ->public()
    ;
    $services->alias(ApiAlertNotifierInterface::class, RecordingApiAlertNotifier::class);

    $services->set(McpOAuthTestConfiguration::EXT_AUTHENTICATOR_SERVICE_ID, PersonalAccessTokenAuthenticator::class)
        ->autowire()
        ->arg('$channel', ApiLogChannel::Ext)
        ->arg('$loggedRouteParams', [McpOAuthTestConfiguration::EXT_PARAMETER_IDENTIFIER])
    ;

    $services->set(McpEndpointController::class)
        ->autowire()
        ->autoconfigure()
    ;

    $services->set(UserRepository::class)
        ->arg('$registry', service(ManagerRegistry::class))
        ->tag('doctrine.repository_service')
    ;

    $services->set(UserFixtures::class)
        ->call('setEntityManager', [service(EntityManagerInterface::class)])
        ->tag(AnzuSystemsCommonBundle::TAG_DATA_FIXTURE)
    ;

    $services->set(InMemoryRefreshTokenStorage::class)
        ->public()
    ;

    $services->set(ExampleToolVoter::class)
        ->autowire()
        ->autoconfigure()
    ;

    $toolDefinitions = [];
    foreach (ExampleTool::READ_ONLY_BY_NAME as $toolName => $readOnly) {
        $toolDefinitions[$toolName] = inline_service(McpToolDefinition::class)
            ->arg('$permission', $toolName)
            ->arg('$readOnly', $readOnly)
            ->arg('$category', ExampleTool::CATEGORY)
            ->arg('$explicitGrant', ExampleTool::EXPLICIT_READ === $toolName)
        ;
    }
    $services->set(McpToolDefinitions::class)
        ->arg('$definitions', $toolDefinitions)
    ;

    $services->set(McpToolAccessChecker::class)
        ->autowire()
    ;

    if (AnzuTestKernel::ENVIRONMENT_OAUTH2 === $configurator->env()) {
        $services->set(MockHttpClient::class)
            ->public()
        ;
        $services->alias(HttpClientInterface::class, MockHttpClient::class);
    }
};
