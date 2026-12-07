<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Factory;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;

final readonly class McpOAuthRedirectUrlFactory
{
    public const string QUERY_ERROR = 'error';
    public const string QUERY_ISSUER = 'iss';

    private const string QUERY_START = '?';
    private const string QUERY_SEPARATOR = '&';

    public function __construct(
        private McpOAuthServerMetadataProvider $metadataProvider,
    ) {
    }

    public function createCodeUrl(string $redirectUri, string $code, ?string $state): string
    {
        return $this->createUrl(redirectUri: $redirectUri, query: [McpOAuthParameters::CODE => $code], state: $state);
    }

    public function createErrorUrl(string $redirectUri, string $error, ?string $state): string
    {
        return $this->createUrl(redirectUri: $redirectUri, query: [self::QUERY_ERROR => $error], state: $state);
    }

    /**
     * @param array<string, string> $query
     */
    private function createUrl(string $redirectUri, array $query, ?string $state): string
    {
        if (is_string($state)) {
            $query[McpOAuthParameters::STATE] = $state;
        }
        $query[self::QUERY_ISSUER] = $this->metadataProvider->provideIssuer();
        $separator = str_contains($redirectUri, self::QUERY_START) ? self::QUERY_SEPARATOR : self::QUERY_START;

        return $redirectUri . $separator . http_build_query(data: $query, encoding_type: PHP_QUERY_RFC3986);
    }
}
