<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Controller\Api;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningKeysUnavailableException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningSignatureException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\McpLeakedTokenRequestException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Facade\McpLeakedTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Factory\McpLeakedTokenResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\CommonBundle\Controller\AbstractAnzuApiController;
use AnzuSystems\CommonBundle\Log\Helper\AuditLogResourceHelper;
use AnzuSystems\CommonBundle\Mcp\Event\Listener\McpHostRouteListener;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Exception\AppReadOnlyModeException;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use OpenApi\Attributes as OA;
use Psr\Cache\InvalidArgumentException;
use RedisException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [McpHostRouteListener::ALLOWED_ON_MCP_HOST => true])]
#[OA\Tag('McpLeakedToken')]
final class McpLeakedTokenController extends AbstractAnzuApiController
{
    public function __construct(
        private readonly McpLeakedTokenFacade $leakedTokenFacade,
        private readonly McpLeakedTokenResponseFactory $responseFactory,
        private readonly McpOAuthResponseFactory $oAuthResponseFactory,
        private readonly McpOAuthRateLimiter $rateLimiter,
    ) {
    }

    /**
     * @throws AppReadOnlyModeException
     * @throws RedisException
     * @throws SerializerException
     */
    #[Route('/api/mcp/leaked-tokens', name: 'auth_mcp_leaked_token_report', methods: [Request::METHOD_POST])]
    public function report(Request $request): JsonResponse
    {
        AuditLogResourceHelper::excludeFromAuditLogs($request);
        AuditLogResourceHelper::excludeContentFromLogs($request);
        AnzuApp::throwOnReadOnlyMode();
        try {
            $this->rateLimiter->consume($request);
            $this->leakedTokenFacade->revokeFromPublicContent($request->getContent());

            return $this->responseFactory->createAcceptedResponse();
        } catch (McpOAuthRateLimitException $exception) {
            return $this->oAuthResponseFactory->createTokenRateLimitResponse($exception);
        } catch (McpLeakedTokenRequestException) {
            return $this->responseFactory->createInvalidRequestResponse();
        }
    }

    /**
     * @throws AppReadOnlyModeException
     * @throws InvalidArgumentException
     * @throws RedisException
     * @throws SerializerException
     */
    #[Route('/api/mcp/leaked-tokens/github', name: 'auth_mcp_leaked_token_github', methods: [Request::METHOD_POST])]
    public function reportFromGithub(Request $request): JsonResponse
    {
        AuditLogResourceHelper::excludeFromAuditLogs($request);
        AuditLogResourceHelper::excludeContentFromLogs($request);
        AnzuApp::throwOnReadOnlyMode();
        try {
            $this->leakedTokenFacade->revokeFromGithubContent(
                content: $request->getContent(),
                keyIdentifier: $request->headers->get(GithubSecretScanningSignatureChecker::HEADER_KEY_IDENTIFIER),
                signature: $request->headers->get(GithubSecretScanningSignatureChecker::HEADER_SIGNATURE),
            );
        } catch (GithubSecretScanningSignatureException) {
            return $this->responseFactory->createUnauthorizedResponse();
        } catch (GithubSecretScanningKeysUnavailableException) {
            return $this->responseFactory->createUnavailableResponse();
        } catch (McpLeakedTokenRequestException) {
            return $this->responseFactory->createInvalidRequestResponse();
        }

        return $this->responseFactory->createGithubResponse();
    }
}
