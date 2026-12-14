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
        return new McpOAuthParameters($this->parseQueryString($queryString));
    }

    /**
     * @throws McpOAuthTokenException
     */
    public function createFromTokenRequest(Request $request): McpOAuthParameters
    {
        if (StringHelper::isNotSame((string) $request->getContentTypeFormat(), self::FORM_FORMAT)) {
            throw new McpOAuthTokenException(McpOAuthException::ERROR_INVALID_REQUEST);
        }

        return new McpOAuthParameters(
            values: $this->parseQueryString($request->getContent()),
            clientIp: $request->getClientIp(),
        );
    }

    /**
     * @return array<string, list<string>>
     */
    private function parseQueryString(string $queryString): array
    {
        $values = HeaderUtils::parseQuery(query: $queryString, ignoreBrackets: true);
        unset($values[self::EMPTY_PAIR_NAME]);

        return $values;
    }
}
