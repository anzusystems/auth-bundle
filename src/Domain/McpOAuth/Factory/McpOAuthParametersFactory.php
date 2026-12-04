<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Factory;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthTokenException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use Symfony\Component\HttpFoundation\HeaderUtils;
use Symfony\Component\HttpFoundation\Request;

final readonly class McpOAuthParametersFactory
{
    private const string FORM_FORMAT = 'form';
    private const string EMPTY_PAIR_NAME = '';

    public function createFromQueryString(string $queryString): McpOAuthParameters
    {
        $values = HeaderUtils::parseQuery(query: $queryString, ignoreBrackets: true);
        unset($values[self::EMPTY_PAIR_NAME]);

        return new McpOAuthParameters($values);
    }

    /**
     * @throws McpOAuthTokenException
     */
    public function createFromTokenRequest(Request $request): McpOAuthParameters
    {
        if (StringHelper::isNotSame((string) $request->getContentTypeFormat(), self::FORM_FORMAT)) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_REQUEST);
        }

        return $request->getContent() |> $this->createFromQueryString(...);
    }
}
