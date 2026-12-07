<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Security\Authentication;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenToolsUpdateDto;
use AnzuSystems\AuthBundle\Tests\Controller\AbstractControllerTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\Mcp\ExampleTool;
use AnzuSystems\AuthBundle\Tests\McpOAuthTestTrait;
use AnzuSystems\CommonBundle\Model\Enum\McpAuthMethod;
use DateTimeImmutable;
use Symfony\Component\HttpFoundation\Response;

final class PersonalAccessTokenFirewallTest extends AbstractControllerTestCase
{
    use McpOAuthTestTrait;

    public function testTokenReachesTheMcpEndpointWithItsTools(): void
    {
        $token = $this->createToken(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            writeTools: [ExampleTool::WRITE],
            readTools: [ExampleTool::READ],
            explicitReadTools: [ExampleTool::EXPLICIT_READ],
        );

        $response = $this->requestMcpEndpoint($token->token);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame(
            [
                'userId' => UserFixtures::TOKEN_MANAGER_ID,
                'readTools' => [ExampleTool::READ],
                'writeTools' => [ExampleTool::WRITE],
                'explicitToolNames' => [ExampleTool::EXPLICIT_READ],
                'connection' => [
                    'authMethod' => McpAuthMethod::PersonalAccessToken->value,
                    'id' => $token->personalAccessToken->getId(),
                    'clientId' => null,
                    'clientName' => self::TOKEN_NAME,
                ],
            ],
            json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testUpdateToolsAppliesFromTheNextRequest(): void
    {
        $token = $this->createToken(
            userId: UserFixtures::TOKEN_MANAGER_ID,
            writeTools: [ExampleTool::WRITE],
            readTools: [ExampleTool::READ],
            explicitReadTools: [ExampleTool::EXPLICIT_READ],
        );
        $this->requestMcpEndpoint($token->token);
        $dto = new PersonalAccessTokenToolsUpdateDto();
        $dto->readTools = [];
        $dto->writeTools = [];
        self::getContainer()->get(PersonalAccessTokenFacade::class)->updateTools($token->personalAccessToken, $dto);

        $response = $this->requestMcpEndpoint($token->token);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $body = json_decode(json: (string) $response->getContent(), associative: true, flags: JSON_THROW_ON_ERROR);
        self::assertSame([], $body['readTools']);
        self::assertSame([], $body['writeTools']);
        self::assertSame([], $body['explicitToolNames']);
    }

    public function testRevokedTokenIsRefused(): void
    {
        $token = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        self::getContainer()->get(PersonalAccessTokenFacade::class)->revoke($token->personalAccessToken);

        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($token->token)->getStatusCode());
    }

    public function testExpiredTokenIsRefused(): void
    {
        $token = $this->createToken(UserFixtures::TOKEN_MANAGER_ID);
        $token->personalAccessToken->setExpiresAt(new DateTimeImmutable('-1 year'));
        $this->getEntityManager()->flush();

        self::assertSame(Response::HTTP_UNAUTHORIZED, $this->requestMcpEndpoint($token->token)->getStatusCode());
    }
}
