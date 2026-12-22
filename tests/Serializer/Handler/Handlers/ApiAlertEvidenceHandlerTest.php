<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Serializer\Handler\Handlers;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\ApiAlertEvidence;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\ApiAlertTestTrait;
use AnzuSystems\AuthBundle\Tests\Data\ApiAlert\TestCallVolumeParam;
use AnzuSystems\SerializerBundle\Serializer;
use PHPUnit\Framework\Attributes\DataProvider;

final class ApiAlertEvidenceHandlerTest extends AbstractKernelTestCase
{
    use ApiAlertTestTrait;

    /**
     * @param array<string, int> $params
     */
    #[DataProvider('paramsDataProvider')]
    public function testParamsReadFromTheDatabaseStayAnObject(array $params, string $expectedParams): void
    {
        $serializer = self::getContainer()->get(Serializer::class);
        $connection = $this->createPersonalAccessTokenConnection();
        $evidence = new ApiAlertEvidence(hour: null, connectionType: null, comparisons: [], params: $params, historyDays: self::HISTORY_DAYS);
        $this->createAlert(connection: $connection)->setEvidence($serializer->toArray($evidence));
        $this->getEntityManager()->flush();

        $content = $serializer->serialize($this->findAlert($connection));

        self::assertStringContainsString(sprintf('"params":%s,', $expectedParams), $content);
    }

    public function testListsMissingInAnOldAlertAreEmpty(): void
    {
        $serializer = self::getContainer()->get(Serializer::class);
        $connection = $this->createPersonalAccessTokenConnection();
        $alert = $this->createAlert($connection);
        $alert->setEvidence(array_diff_key(
            $alert->getEvidence(),
            [self::EVIDENCE_PENDING_VALUES => true, self::EVIDENCE_CONFIRMED_VALUES => true],
        ));
        $this->getEntityManager()->flush();

        $content = $serializer->serialize($this->findAlert($connection));

        self::assertStringContainsString(
            sprintf('"%s":[],"%s":[]', self::EVIDENCE_PENDING_VALUES, self::EVIDENCE_CONFIRMED_VALUES),
            $content,
        );
    }

    /**
     * @return iterable<string, array{params: array<string, int>, expectedParams: string}>
     */
    public static function paramsDataProvider(): iterable
    {
        yield 'rule without parameters' => ['params' => [], 'expectedParams' => '{}'];
        yield 'rule with a parameter' => [
            'params' => [TestCallVolumeParam::MinCalls->value => TestCallVolumeParam::MIN_CALLS],
            'expectedParams' => sprintf('{"%s":%d}', TestCallVolumeParam::MinCalls->value, TestCallVolumeParam::MIN_CALLS),
        ];
    }
}
