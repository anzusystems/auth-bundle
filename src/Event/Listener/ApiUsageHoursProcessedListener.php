<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Event\Listener;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Facade\ApiAlertDetectionFacade;
use AnzuSystems\CommonBundle\Event\ApiUsageHoursProcessedEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

#[AsEventListener(event: ApiUsageHoursProcessedEvent::class)]
final readonly class ApiUsageHoursProcessedListener
{
    public function __construct(
        private ApiAlertDetectionFacade $detectionFacade,
    ) {
    }

    public function __invoke(ApiUsageHoursProcessedEvent $event): void
    {
        $this->detectionFacade->detect($event);
    }
}
