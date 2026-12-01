<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Controller\Api;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRequestDecidedException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthAuthorizationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Mapper\McpOAuthAuthorizationRequestAdmMapper;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationRequestAdmDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentResultDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\AuthBundle\Security\McpPermission;
use AnzuSystems\CommonBundle\Controller\AbstractAnzuApiController;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Log\Helper\AuditLogResourceHelper;
use AnzuSystems\CommonBundle\Model\OpenApi\Parameter\OAParameterPath;
use AnzuSystems\CommonBundle\Model\OpenApi\Request\OARequest;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponse;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseError;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseForbidden;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseNotFound;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseUnauthorized;
use AnzuSystems\CommonBundle\Model\OpenApi\Response\OAResponseValidation;
use AnzuSystems\SerializerBundle\Attributes\SerializeParam;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use OpenApi\Attributes as OA;
use Random\RandomException;
use RedisException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

#[Route('/mcp-oauth-authorization-request', name: 'auth_mcp_oauth_authorization_request_')]
#[OA\Tag('McpOAuth')]
final class McpOAuthAuthorizationRequestController extends AbstractAnzuApiController
{
    private const string REQUEST_ID = 'requestId';

    public function __construct(
        private readonly McpOAuthAuthorizationRequestStore $requestStore,
        private readonly McpOAuthAuthorizationRequestAdmMapper $requestAdmMapper,
        private readonly McpOAuthAuthorizationFacade $authorizationFacade,
    ) {
    }

    /**
     * @throws RedisException
     * @throws SerializerException
     */
    #[Route('/{requestId}', name: 'get_one', requirements: [self::REQUEST_ID => McpOAuthSecretFactory::REQUEST_ID_REQUIREMENT], methods: [Request::METHOD_GET])]
    #[OAParameterPath(self::REQUEST_ID), OAResponse(McpOAuthAuthorizationRequestAdmDto::class), OAResponseNotFound, OAResponseUnauthorized, OAResponseForbidden]
    public function getOne(string $requestId): JsonResponse
    {
        $this->denyAccessUnlessGranted(McpPermission::MCP_CONNECT);
        $request = $this->requestStore->findOneByRequestId($requestId) ?? throw $this->createNotFoundException();

        return $this->okResponse($this->requestAdmMapper->map($request));
    }

    /**
     * @throws McpOAuthRequestDecidedException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     * @throws ValidationException
     */
    #[Route('/{requestId}/approve', name: 'approve', requirements: [self::REQUEST_ID => McpOAuthSecretFactory::REQUEST_ID_REQUIREMENT], methods: [Request::METHOD_POST])]
    #[OAParameterPath(self::REQUEST_ID), OARequest(McpOAuthConsentDto::class), OAResponse(McpOAuthConsentResultDto::class), OAResponseValidation, OAResponseNotFound, OAResponseUnauthorized, OAResponseForbidden]
    #[OAResponseError(response: Response::HTTP_CONFLICT, description: 'The request is decided already.')]
    public function approve(Request $request, string $requestId, #[SerializeParam] McpOAuthConsentDto $consent): JsonResponse
    {
        $this->denyAccessUnlessGranted(McpPermission::MCP_CONNECT);
        if (false === empty($consent->writeTools)) {
            $this->denyAccessUnlessGranted(McpPermission::MCP_CONNECT_WITH_WRITE_TOOLS);
        }
        // The response carries the approval secret, and the audit log stores response bodies.
        AuditLogResourceHelper::excludeFromAuditLogs($request);

        return $this->okResponse($this->authorizationFacade->approve(requestId: $requestId, consent: $consent, user: $this->getUser()));
    }

    /**
     * @throws McpOAuthRequestDecidedException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    #[Route('/{requestId}/deny', name: 'deny', requirements: [self::REQUEST_ID => McpOAuthSecretFactory::REQUEST_ID_REQUIREMENT], methods: [Request::METHOD_POST])]
    #[OAParameterPath(self::REQUEST_ID), OAResponse(McpOAuthConsentResultDto::class), OAResponseNotFound, OAResponseUnauthorized]
    #[OAResponseError(response: Response::HTTP_CONFLICT, description: 'The request is decided already.')]
    public function deny(Request $request, string $requestId): JsonResponse
    {
        // No permission: a user who may not connect still ends the flow the client started.
        AuditLogResourceHelper::excludeFromAuditLogs($request);

        return $this->okResponse($this->authorizationFacade->deny($requestId));
    }
}
