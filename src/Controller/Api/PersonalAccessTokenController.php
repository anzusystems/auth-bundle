<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Controller\Api;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\CommonBundle\Controller\AbstractAnzuApiController;
use AnzuSystems\CommonBundle\Log\Helper\AuditLogResourceHelper;
use AnzuSystems\CommonBundle\Model\Enum\ApiLogChannel;
use AnzuSystems\CommonBundle\Model\OpenApi\Parameter\OAParameterPath;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponse;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseForbidden;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseNotFound;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseUnauthorized;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Exception\AppReadOnlyModeException;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use OpenApi\Attributes as OA;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Routing\Requirement\Requirement;

#[Route('/personal-access-token', name: 'auth_personal_access_token_')]
#[OA\Tag('PersonalAccessToken')]
final class PersonalAccessTokenController extends AbstractAnzuApiController
{
    public function __construct(
        private readonly PersonalAccessTokenRepository $repository,
        private readonly PersonalAccessTokenFacade $facade,
    ) {
    }

    /**
     * @throws SerializerException
     */
    #[Route('/user/{userId}', name: 'get_list_by_user', requirements: ['userId' => Requirement::POSITIVE_INT], methods: [Request::METHOD_GET])]
    #[OAParameterPath('userId'), OAResponse([AbstractPersonalAccessToken::class]), OAResponseUnauthorized, OAResponseForbidden]
    public function getListByUser(int $userId): JsonResponse
    {
        $this->denyAccessUnlessGranted(McpPermission::MCP_MANAGE_CONNECTIONS);

        return $this->okResponse($this->repository->findAllActiveByUserId(userId: $userId, channel: ApiLogChannel::Mcp, now: AnzuApp::date()));
    }

    /**
     * @throws AppReadOnlyModeException
     * @throws SerializerException
     */
    #[Route('/{id}/revoke', name: 'revoke', requirements: ['id' => Requirement::POSITIVE_INT], methods: [Request::METHOD_PATCH])]
    #[OAParameterPath('id'), OAResponse(AbstractPersonalAccessToken::class), OAResponseNotFound, OAResponseUnauthorized]
    public function revoke(Request $request, int $id): JsonResponse
    {
        AnzuApp::throwOnReadOnlyMode();
        // No permission for own tokens: a user revokes them also after losing auth_mcp_connect.
        $personalAccessToken = $this->isGranted(McpPermission::MCP_MANAGE_CONNECTIONS)
            ? $this->repository->find($id)
            : $this->repository->findOneByIdAndUser($id, $this->getUser());
        if (null === $personalAccessToken || $personalAccessToken->getChannel()->isNot(ApiLogChannel::Mcp)) {
            throw $this->createNotFoundException();
        }
        AuditLogResourceHelper::setResourceByEntity(request: $request, entity: $personalAccessToken);

        return $this->okResponse($this->facade->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createByUser($this->getUser())));
    }
}
