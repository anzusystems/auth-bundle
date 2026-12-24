<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Serializer\Handler\Handlers;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\SerializerBundle\Serializer;

final class ApiAlertEvidenceHandlerTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    public function testEmptyParamsReadFromTheDatabaseStayAnObject(): void
    {
        $serializer = self::getContainer()->get(Serializer::class);
        $connection = $this->createPersonalAccessTokenConnection();
        $evidence = new ApiAlertEvidence(hour: null, connectionType: null, comparisons: [], params: [], historyDays: self::HISTORY_DAYS);
        $this->createAlert(connection: $connection)->setEvidence($serializer->toArray($evidence));
        $this->getEntityManager()->flush();

        $content = $serializer->serialize($this->findAlert($connection));

        self::assertStringContainsString('"params":{},', $content);
    }
}
