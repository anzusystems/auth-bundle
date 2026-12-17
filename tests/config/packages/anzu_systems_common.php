<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AnzuSystems\AuthBundle\Command\CreatePersonalAccessTokenCommand;
use AnzuSystems\AuthBundle\Command\ListPersonalAccessTokensCommand;
use AnzuSystems\AuthBundle\Command\UpdatePersonalAccessTokenToolsCommand;
use AnzuSystems\AuthBundle\Tests\Data\Entity\ApiUsageHourly;
use AnzuSystems\AuthBundle\Tests\Data\Entity\User;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\CommonBundle\Command\GenerateFixturesCommand;
use Doctrine\ORM\Tools\Console\Command\SchemaTool\CreateCommand;

return [
    'anzu_systems_common' => [
        'settings' => [
            'app_redis' => 'TestRedis',
            'user_entity_class' => User::class,
            'app_entity_namespace' => 'AnzuSystems\AuthBundle\Tests\Data\Entity',
            'unlocked_commands' => [
                CreateCommand::class,
                GenerateFixturesCommand::class,
                CreatePersonalAccessTokenCommand::class,
                ListPersonalAccessTokensCommand::class,
                UpdatePersonalAccessTokenToolsCommand::class,
            ],
        ],
        'health_check' => [
            'enabled' => false,
        ],
        'api_log' => [
            'enabled' => true,
            'usage_hourly_entity_class' => ApiUsageHourly::class,
            'rejected_request_rate_limiter' => McpOAuthTestConfiguration::REJECTED_LOG_RATE_LIMITER_SERVICE_ID,
        ],
        // No MongoDB runs next to the tests: the clients connect lazily and the log messages stay in the in-memory transport.
        'logs' => [
            'messenger_transport' => [
                'name' => 'common_bundle_log',
                'dsn' => 'in-memory://',
            ],
            'journal' => [
                'mongo' => [
                    'uri' => 'mongodb://localhost:27017',
                    'username' => 'example',
                    'password' => 'example',
                    'database' => 'authbundle',
                ],
            ],
            'audit' => [
                'mongo' => [
                    'uri' => 'mongodb://localhost:27017',
                    'username' => 'example',
                    'password' => 'example',
                    'database' => 'authbundle',
                ],
            ],
        ],
    ],
];
