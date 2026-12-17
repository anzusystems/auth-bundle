<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Controller\Api;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthPageException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRedirectException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRegistrationException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthTokenException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthAuthorizationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthClientRegistrationFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthParametersFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthResponseFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\RateLimiter\McpOAuthRateLimiter;
use AnzuSystems\CommonBundle\Controller\AbstractAnzuApiController;
use AnzuSystems\CommonBundle\Log\Helper\AuditLogResourceHelper;
use AnzuSystems\CommonBundle\Mcp\Event\Listener\McpHostRouteListener;
use AnzuSystems\CommonBundle\Mcp\Security\McpHostChecker;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Psr\Cache\InvalidArgumentException;
use Psr\Log\LoggerInterface;
use Random\RandomException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Routing\Requirement\Requirement;
use Throwable;

#[Route(defaults: [McpHostRouteListener::ALLOWED_ON_MCP_HOST => true])]
final class McpOAuthServerController extends AbstractAnzuApiController
{
    private const string QUERY_STRING = 'QUERY_STRING';
    private const string LOG_MESSAGE_TOKEN_FAILED = 'MCP OAuth token request failed.';
    private const string LOG_MESSAGE_REGISTRATION_FAILED = 'MCP OAuth client registration failed.';

    public function __construct(
        private readonly McpHostChecker $mcpHostChecker,
        private readonly McpOAuthServerMetadataProvider $metadataProvider,
        private readonly McpOAuthAuthorizationFacade $authorizationFacade,
        private readonly McpOAuthTokenFacade $tokenFacade,
        private readonly McpOAuthParametersFactory $parametersFactory,
        private readonly McpOAuthResponseFactory $responseFactory,
        private readonly McpOAuthRateLimiter $rateLimiter,
        private readonly LoggerInterface $logger,
        private readonly McpOAuthClientRegistrationFacade $registrationFacade,
        private readonly McpOAuthConfiguration $configuration,
    ) {
    }

    /**
     * @throws SerializerException
     */
    #[Route('/.well-known/oauth-protected-resource', name: McpOAuthServerMetadataProvider::ROUTE_PROTECTED_RESOURCE, methods: [Request::METHOD_GET])]
    public function protectedResource(Request $request): JsonResponse
    {
        $this->denyUnlessMcpHost($request);

        return $this->responseFactory->createMetadataResponse($this->metadataProvider->provideProtectedResourceMetadata());
    }

    /**
     * @throws SerializerException
     */
    #[Route(
        '/.well-known/oauth-protected-resource/{resourcePath}',
        name: McpOAuthServerMetadataProvider::ROUTE_PROTECTED_RESOURCE_PATH,
        requirements: ['resourcePath' => Requirement::CATCH_ALL],
        methods: [Request::METHOD_GET],
    )]
    public function protectedResourceByPath(Request $request, string $resourcePath): JsonResponse
    {
        $this->denyUnlessMcpHost($request);
        if (false === $this->metadataProvider->isResourcePath($resourcePath)) {
            throw $this->createNotFoundException();
        }

        return $this->responseFactory->createMetadataResponse($this->metadataProvider->provideProtectedResourceMetadata());
    }

    /**
     * @throws SerializerException
     */
    #[Route('/.well-known/oauth-authorization-server', name: 'auth_mcp_oauth_authorization_server', methods: [Request::METHOD_GET])]
    public function authorizationServer(Request $request): JsonResponse
    {
        $this->denyUnlessMcpHost($request);

        return $this->responseFactory->createMetadataResponse($this->metadataProvider->provideAuthorizationServerMetadata());
    }

    /**
     * @throws RandomException
     * @throws SerializerException
     * @throws InvalidArgumentException
     */
    #[Route('/oauth/authorize', name: McpOAuthServerMetadataProvider::ROUTE_AUTHORIZE, methods: [Request::METHOD_GET])]
    public function authorize(Request $request): Response
    {
        $this->denyUnlessMcpHost($request);
        try {
            $this->rateLimiter->consume($request);
            $result = $this->authorizationFacade->authorize(
                parameters: $this->parametersFactory->createFromQueryString((string) $request->server->get(self::QUERY_STRING)),
                browserBinding: $request->cookies->get(McpOAuthResponseFactory::BROWSER_BINDING_COOKIE),
            );
        } catch (McpOAuthRateLimitException $exception) {
            return $this->responseFactory->createPageRateLimitResponse($exception);
        } catch (McpOAuthPageException $exception) {
            return $this->responseFactory->createPageErrorResponse($exception);
        } catch (McpOAuthRedirectException $exception) {
            return $this->responseFactory->createErrorRedirectResponse($exception);
        }

        return $this->responseFactory->createConsentRedirectResponse(
            consentUrl: $this->metadataProvider->provideConsentUrl($result->requestId),
            browserBinding: $result->browserBinding,
        );
    }

    /**
     * @throws RandomException
     * @throws SerializerException
     */
    #[Route('/oauth/authorize/complete', name: McpOAuthServerMetadataProvider::ROUTE_AUTHORIZE_COMPLETE, methods: [Request::METHOD_GET])]
    public function complete(Request $request): Response
    {
        $this->denyUnlessMcpHost($request);
        try {
            $this->rateLimiter->consume($request);
            $redirectUrl = $this->authorizationFacade->complete(
                requestId: (string) $request->query->get(McpOAuthServerMetadataProvider::QUERY_REQUEST),
                browserBinding: $request->cookies->get(McpOAuthResponseFactory::BROWSER_BINDING_COOKIE),
                approval: $request->query->get(McpOAuthServerMetadataProvider::QUERY_APPROVAL),
            );
        } catch (McpOAuthRateLimitException $exception) {
            return $this->responseFactory->createPageRateLimitResponse($exception);
        } catch (McpOAuthPageException $exception) {
            return $this->responseFactory->createPageErrorResponse($exception);
        }

        return $this->responseFactory->createRedirectResponse($redirectUrl);
    }

    /**
     * @throws SerializerException
     */
    #[Route('/oauth/token', name: McpOAuthServerMetadataProvider::ROUTE_TOKEN, methods: [Request::METHOD_POST])]
    public function token(Request $request): JsonResponse
    {
        AuditLogResourceHelper::excludeFromAuditLogs($request);
        AuditLogResourceHelper::excludeContentFromLogs($request);
        $this->denyUnlessMcpHost($request);
        try {
            $this->rateLimiter->consume($request);

            return $this->parametersFactory->createFromTokenRequest($request)
                |> $this->tokenFacade->issue(...)
                |> $this->responseFactory->createTokenResponse(...);
        } catch (McpOAuthRateLimitException $exception) {
            return $this->responseFactory->createTokenRateLimitResponse($exception);
        } catch (McpOAuthTokenException $exception) {
            return $this->responseFactory->createTokenErrorResponse($exception);
        } catch (Throwable $exception) {
            // The exception listener of the application would log the request body with the refresh token and verifier.
            $this->logger->error(self::LOG_MESSAGE_TOKEN_FAILED, ['exception' => $exception]);

            return $this->responseFactory->createServerErrorResponse();
        }
    }

    /**
     * @throws SerializerException
     */
    #[Route('/oauth/register', name: McpOAuthServerMetadataProvider::ROUTE_REGISTER, methods: [Request::METHOD_POST])]
    public function register(Request $request): JsonResponse
    {
        AuditLogResourceHelper::excludeFromAuditLogs($request);
        $this->denyUnlessMcpHost($request);
        if (false === $this->configuration->registrationEnabled) {
            throw $this->createNotFoundException();
        }
        try {
            $this->rateLimiter->consume($request);

            return $this->registrationFacade->register(
                contentType: $request->headers->get('Content-Type'),
                content: $request->getContent(),
            ) |> $this->responseFactory->createRegistrationResponse(...);
        } catch (McpOAuthRateLimitException $exception) {
            return $this->responseFactory->createTokenRateLimitResponse($exception);
        } catch (McpOAuthRegistrationException $exception) {
            return $this->responseFactory->createRegistrationErrorResponse($exception);
        } catch (Throwable $exception) {
            $this->logger->error(self::LOG_MESSAGE_REGISTRATION_FAILED, ['exception' => $exception]);

            return $this->responseFactory->createServerErrorResponse();
        }
    }

    private function denyUnlessMcpHost(Request $request): void
    {
        if (false === $this->mcpHostChecker->isMcpHost($request)) {
            throw $this->createNotFoundException();
        }
    }
}
