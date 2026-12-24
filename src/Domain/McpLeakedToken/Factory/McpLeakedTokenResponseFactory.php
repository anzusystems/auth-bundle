<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Factory;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\McpLeakedTokenErrorResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use AnzuSystems\SerializerBundle\Serializer;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;

final readonly class McpLeakedTokenResponseFactory
{
    private const array CACHE_NO_STORE = ['no_store' => true];
    private const string EMPTY_OBJECT = '{}';
    private const string EMPTY_LIST = '[]';

    public function __construct(
        private Serializer $serializer,
    ) {
    }

    public function createAcceptedResponse(): JsonResponse
    {
        return $this->createResponse(content: self::EMPTY_OBJECT, status: Response::HTTP_ACCEPTED);
    }

    public function createGithubResponse(): JsonResponse
    {
        return $this->createResponse(content: self::EMPTY_LIST, status: Response::HTTP_OK);
    }

    /**
     * @throws SerializerException
     */
    public function createInvalidRequestResponse(): JsonResponse
    {
        return $this->createResponse(
            content: $this->serializer->serialize(new McpLeakedTokenErrorResponseDto(McpOAuthException::ERROR_INVALID_REQUEST)),
            status: Response::HTTP_BAD_REQUEST,
        );
    }

    public function createUnauthorizedResponse(): JsonResponse
    {
        return $this->createResponse(content: self::EMPTY_OBJECT, status: Response::HTTP_UNAUTHORIZED);
    }

    public function createUnavailableResponse(): JsonResponse
    {
        return $this->createResponse(content: self::EMPTY_OBJECT, status: Response::HTTP_SERVICE_UNAVAILABLE);
    }

    private function createResponse(string $content, int $status): JsonResponse
    {
        $response = new JsonResponse(data: $content, status: $status, json: true);
        $response->setCache(self::CACHE_NO_STORE);

        return $response;
    }
}
