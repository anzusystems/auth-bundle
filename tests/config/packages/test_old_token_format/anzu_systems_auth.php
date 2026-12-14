<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;

return static function (ContainerConfigurator $container): void {
    $container->import('../test/*.php');
    $container->extension('anzu_systems_auth', [
        'personal_access_token' => [
            'token_format' => McpTokenFormat::Old->value,
        ],
    ]);
};
