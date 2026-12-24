<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Controller\Api;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Model\PersonalAccessTokenTool;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\CommonBundle\Controller\AbstractAnzuApiController;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Log\Helper\AuditLogResourceHelper;
use AnzuSystems\CommonBundle\Model\OpenApi\Parameter\OAParameterPath;
use AnzuSystems\CommonBundle\Model\OpenApi\Request\OARequest;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponse;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseForbidden;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseNotFound;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseUnauthorized;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseValidation;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Exception\AppReadOnlyModeException;
use AnzuSystems\SerializerBundle\Attributes\SerializeParam;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use OpenApi\Attributes as OA;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Routing\Requirement\Requirement;

#[Route('/mcp-oauth-grant', name: 'auth_mcp_oauth_grant_')]
#[OA\Tag('McpOAuth')]
final class McpOAuthGrantController extends AbstractAnzuApiController
{
    public function __construct(
        private readonly McpOAuthGrantRepository $grantRepository,
        private readonly McpOAuthGrantFacade $grantFacade,
        private readonly PersonalAccessTokenToolResolver $toolResolver,
    ) {
    }

    /**
     * @throws SerializerException
     */
    #[Route('', name: 'get_list', methods: [Request::METHOD_GET])]
    #[OAResponse([AbstractMcpOAuthGrant::class]), OAResponseUnauthorized]
    public function getList(): JsonResponse
    {
        return $this->okResponse($this->grantRepository->findAllActiveByUserId((int) $this->getUser()->getId(), AnzuApp::date()));
    }

    /**
     * @throws SerializerException
     */
    #[Route('/user/{userId}', name: 'get_list_by_user', requirements: ['userId' => Requirement::POSITIVE_INT], methods: [Request::METHOD_GET])]
    #[OAParameterPath('userId'), OAResponse([AbstractMcpOAuthGrant::class]), OAResponseUnauthorized, OAResponseForbidden]
    public function getListByUser(int $userId): JsonResponse
    {
        $this->denyAccessUnlessGranted(McpPermission::MCP_MANAGE_CONNECTIONS);

        return $this->okResponse($this->grantRepository->findAllActiveByUserId($userId, AnzuApp::date()));
    }

    /**
     * @throws SerializerException
     */
    #[Route('/tools', name: 'get_tools', methods: [Request::METHOD_GET])]
    #[OAResponse([PersonalAccessTokenTool::class]), OAResponseUnauthorized, OAResponseForbidden]
    public function getTools(): JsonResponse
    {
        $this->denyAccessUnlessGranted(McpPermission::MCP_CONNECT);

        return $this->okResponse(
            $this->toolResolver->resolveGrantableTools(
                withWriteTools: $this->isGranted(McpPermission::MCP_CONNECT_WITH_WRITE_TOOLS),
            )
        );
    }

    /**
     * @throws AppReadOnlyModeException
     * @throws SerializerException
     * @throws ValidationException
     */
    #[Route('/{id}/tools', name: 'update_tools', requirements: ['id' => Requirement::POSITIVE_INT], methods: [Request::METHOD_PATCH])]
    #[OAParameterPath('id'), OARequest(McpOAuthConsentDto::class), OAResponse(AbstractMcpOAuthGrant::class), OAResponseValidation, OAResponseNotFound, OAResponseUnauthorized, OAResponseForbidden]
    public function updateTools(Request $request, int $id, #[SerializeParam] McpOAuthConsentDto $tools): JsonResponse
    {
        AnzuApp::throwOnReadOnlyMode();
        $this->denyAccessUnlessGranted(McpPermission::MCP_CONNECT);
        if (false === empty($tools->writeTools)) {
            $this->denyAccessUnlessGranted(McpPermission::MCP_CONNECT_WITH_WRITE_TOOLS);
        }
        // Only the owner, even with auth_mcp_manageConnections: more tools is a consent, which the owner alone gives.
        $grant = $this->grantRepository->findOneByIdAndUser($id, $this->getUser());
        if (null === $grant || false === $grant->isActive(AnzuApp::date())) {
            throw $this->createNotFoundException();
        }
        AuditLogResourceHelper::setResourceByEntity(request: $request, entity: $grant);

        return $this->okResponse($this->grantFacade->updateTools($grant, $tools));
    }

    /**
     * @throws AppReadOnlyModeException
     * @throws SerializerException
     */
    #[Route('/{id}/revoke', name: 'revoke', requirements: ['id' => Requirement::POSITIVE_INT], methods: [Request::METHOD_PATCH])]
    #[OAParameterPath('id'), OAResponse(AbstractMcpOAuthGrant::class), OAResponseNotFound, OAResponseUnauthorized]
    public function revoke(Request $request, int $id): JsonResponse
    {
        AnzuApp::throwOnReadOnlyMode();
        // No permission for own connections: a user disconnects them also after losing auth_mcp_connect.
        $grant = $this->isGranted(McpPermission::MCP_MANAGE_CONNECTIONS)
            ? $this->grantRepository->find($id)
            : $this->grantRepository->findOneByIdAndUser($id, $this->getUser());
        if (null === $grant) {
            throw $this->createNotFoundException();
        }
        AuditLogResourceHelper::setResourceByEntity(request: $request, entity: $grant);

        return $this->okResponse($this->grantFacade->revoke(grant: $grant, cause: McpConnectionRevocationCause::createByUser($this->getUser())));
    }
}
