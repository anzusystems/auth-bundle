<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Factory;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthPageException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRateLimitException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRedirectException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRegistrationException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthTokenException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientRegistrationResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthErrorResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthTokenResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\SerializerBundle\Context\SerializationContext;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Serializer;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Twig\Environment;

final readonly class McpOAuthResponseFactory
{
    public const string BROWSER_BINDING_COOKIE = '__Host-anzu_mcp_oauth';
    public const string ERROR_TEMPLATE = '@AnzuSystemsAuth/McpOAuth/error.html.twig';
    public const int RETRY_AFTER_SECONDS = 30;
    public const int METADATA_MAX_AGE_SECONDS = 300;

    private const string COOKIE_PATH = '/';
    private const string HEADER_PRAGMA = 'Pragma';
    private const string HEADER_RETRY_AFTER = 'Retry-After';
    private const string PRAGMA_NO_CACHE = 'no-cache';
    private const array CACHE_NO_STORE = ['no_store' => true];

    public function __construct(
        private Environment $twig,
        private Serializer $serializer,
        private McpOAuthRedirectUrlFactory $redirectUrlFactory,
    ) {
    }

    /**
     * @throws SerializerException
     */
    public function createMetadataResponse(object $metadata): JsonResponse
    {
        $response = $this->createJsonResponse(data: $metadata, context: SerializationContext::create()->setSerializeNulls(false));
        $response->setPublic();
        $response->setMaxAge(self::METADATA_MAX_AGE_SECONDS);

        return $response;
    }

    public function createConsentRedirectResponse(string $consentUrl, string $browserBinding): RedirectResponse
    {
        $response = $this->createRedirectResponse($consentUrl);
        $response->headers->setCookie(
            Cookie::create(self::BROWSER_BINDING_COOKIE)
                ->withValue($browserBinding)
                ->withExpires(time() + McpOAuthAuthorizationRequestStore::LIFETIME_SECONDS)
                ->withPath(self::COOKIE_PATH)
                ->withSecure(true)
                ->withHttpOnly(true)
                ->withSameSite(Cookie::SAMESITE_LAX)
        );

        return $response;
    }

    public function createRedirectResponse(string $url): RedirectResponse
    {
        $response = new RedirectResponse($url);
        $response->setCache(self::CACHE_NO_STORE);

        return $response;
    }

    public function createErrorRedirectResponse(McpOAuthRedirectException $exception): RedirectResponse
    {
        return $this->createRedirectResponse(
            $this->redirectUrlFactory->createErrorUrl(
                redirectUri: $exception->redirectUri,
                error: $exception->error,
                state: $exception->state,
            )
        );
    }

    public function createPageErrorResponse(McpOAuthPageException $exception): Response
    {
        $response = $this->createPageResponse($exception->pageError);
        if ($exception->pageError->is(McpOAuthPageError::Unavailable)) {
            $response->headers->set(self::HEADER_RETRY_AFTER, (string) self::RETRY_AFTER_SECONDS);
        }

        return $response;
    }

    public function createPageRateLimitResponse(McpOAuthRateLimitException $exception): Response
    {
        $response = $this->createPageResponse(McpOAuthPageError::TooManyRequests);
        $response->headers->set(self::HEADER_RETRY_AFTER, (string) $exception->retryAfterSeconds);

        return $response;
    }

    /**
     * @throws SerializerException
     */
    public function createTokenResponse(McpOAuthTokenResponseDto $token): JsonResponse
    {
        return $this->createJsonResponse($token) |> $this->withoutTokenCaching(...);
    }

    /**
     * @throws SerializerException
     */
    public function createTokenErrorResponse(McpOAuthTokenException $exception): JsonResponse
    {
        $response = $this->createJsonResponse(
            data: new McpOAuthErrorResponseDto(error: $exception->error, errorDescription: $exception->getDescription()),
            status: $exception->getStatusCode(),
        );
        if (Response::HTTP_SERVICE_UNAVAILABLE === $exception->getStatusCode()) {
            $response->headers->set(self::HEADER_RETRY_AFTER, (string) self::RETRY_AFTER_SECONDS);
        }

        return $this->withoutTokenCaching($response);
    }

    /**
     * @throws SerializerException
     */
    public function createTokenRateLimitResponse(McpOAuthRateLimitException $exception): JsonResponse
    {
        $response = $this->createJsonResponse(
            data: new McpOAuthErrorResponseDto(error: McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE, errorDescription: $exception->getMessage()),
            status: Response::HTTP_TOO_MANY_REQUESTS,
        );
        $response->headers->set(self::HEADER_RETRY_AFTER, (string) $exception->retryAfterSeconds);

        return $this->withoutTokenCaching($response);
    }

    /**
     * @throws SerializerException
     */
    public function createRegistrationResponse(McpOAuthClientRegistrationResponseDto $registration): JsonResponse
    {
        return $this->createJsonResponse(data: $registration, status: Response::HTTP_CREATED) |> $this->withoutTokenCaching(...);
    }

    /**
     * @throws SerializerException
     */
    public function createRegistrationErrorResponse(McpOAuthRegistrationException $exception): JsonResponse
    {
        return $this->createJsonResponse(
            data: new McpOAuthErrorResponseDto(error: $exception->error, errorDescription: $exception->getDescription()),
            status: Response::HTTP_BAD_REQUEST,
        ) |> $this->withoutTokenCaching(...);
    }

    /**
     * @throws SerializerException
     */
    public function createServerErrorResponse(): JsonResponse
    {
        return $this->createTokenErrorResponse(new McpOAuthTokenException(McpOAuthException::ERROR_SERVER_ERROR));
    }

    /**
     * @throws SerializerException
     */
    private function createJsonResponse(object $data, int $status = Response::HTTP_OK, ?SerializationContext $context = null): JsonResponse
    {
        return new JsonResponse(
            data: $this->serializer->serialize($data, $context),
            status: $status,
            json: true,
        );
    }

    private function createPageResponse(McpOAuthPageError $pageError): Response
    {
        $response = new Response(
            content: $this->twig->render(self::ERROR_TEMPLATE, ['pageError' => $pageError->toString()]),
            status: $pageError->getStatusCode(),
        );
        $response->setCache(self::CACHE_NO_STORE);

        return $response;
    }

    private function withoutTokenCaching(JsonResponse $response): JsonResponse
    {
        $response->setCache(self::CACHE_NO_STORE);
        $response->headers->set(self::HEADER_PRAGMA, self::PRAGMA_NO_CACHE);

        return $response;
    }
}
