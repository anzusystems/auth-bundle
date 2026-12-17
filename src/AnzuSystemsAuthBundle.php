<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle;

use AnzuSystems\AuthBundle\DependencyInjection\Compiler\ApiAlertCompilerPass;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Bundle\Bundle;

final class AnzuSystemsAuthBundle extends Bundle
{
    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        $container->addCompilerPass(new ApiAlertCompilerPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION);
    }
}
