<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\DependencyInjection;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertRuleFacade;
use AnzuSystems\AuthBundle\Domain\ApiAlert\Manager\ApiAlertRuleSettingManager;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * A host calls these services from its own controllers. The test app has none, so without this the container removes
 * them as unused before a test can get them.
 */
final class PublicHostServicesPass implements CompilerPassInterface
{
    private const array SERVICE_IDS = [
        ApiAlertFacade::class,
        ApiAlertRuleFacade::class,
        ApiAlertRuleSettingManager::class,
    ];

    public function process(ContainerBuilder $container): void
    {
        foreach (self::SERVICE_IDS as $serviceId) {
            $container->getDefinition($serviceId)->setPublic(true);
        }
    }
}
