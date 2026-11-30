<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\Handler;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRequestDecidedException;
use AnzuSystems\CommonBundle\Exception\Handler\ExceptionHandlerInterface;
use AnzuSystems\Contracts\AnzuApp;
use Symfony\Component\HttpFoundation\JsonResponse;
use Throwable;

final class McpOAuthRequestDecidedExceptionHandler implements ExceptionHandlerInterface
{
    public function getErrorResponse(Throwable $exception): JsonResponse
    {
        return new JsonResponse(
            [
                'error' => McpOAuthRequestDecidedException::ERROR_MESSAGE,
                'detail' => $exception->getMessage(),
                'contextId' => AnzuApp::getContextId(),
            ],
            JsonResponse::HTTP_CONFLICT
        );
    }

    public function getSupportedExceptionClasses(): array
    {
        return [McpOAuthRequestDecidedException::class];
    }
}
