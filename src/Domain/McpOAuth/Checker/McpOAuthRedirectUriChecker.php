<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Checker;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\CommonBundle\Helper\StringHelper;

final readonly class McpOAuthRedirectUriChecker
{
    public const string SCHEME_HTTPS = 'https';
    public const string SCHEME_HTTP = 'http';
    public const array LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    private const string FRAGMENT_SEPARATOR = '#';
    private const string USERINFO_SEPARATOR = '@';
    private const string ROOT_PATH = '/';

    public function isRegistered(McpOAuthClientMetadataDto $client, string $redirectUri): bool
    {
        if (false === $this->isAcceptable($redirectUri)) {
            return false;
        }

        return array_any(
            $client->redirectUris,
            fn (mixed $registeredUri): bool => is_string($registeredUri) && $this->isSame($registeredUri, $redirectUri),
        );
    }

    public function isLoopback(string $redirectUri): bool
    {
        $host = parse_url($redirectUri, PHP_URL_HOST);

        return is_string($host) && in_array(needle: strtolower($host), haystack: self::LOOPBACK_HOSTS, strict: true);
    }

    private function isAcceptable(string $redirectUri): bool
    {
        if (str_contains($redirectUri, self::FRAGMENT_SEPARATOR) || str_contains($redirectUri, self::USERINFO_SEPARATOR)) {
            return false;
        }
        $scheme = parse_url($redirectUri, PHP_URL_SCHEME);
        $host = parse_url($redirectUri, PHP_URL_HOST);
        if (false === is_string($scheme) || false === is_string($host)) {
            return false;
        }
        if ($this->isLoopback($redirectUri)) {
            return StringHelper::isSame(strtolower($scheme), self::SCHEME_HTTP);
        }

        return StringHelper::isSame(strtolower($scheme), self::SCHEME_HTTPS);
    }

    private function isSame(string $registeredUri, string $redirectUri): bool
    {
        if (false === $this->isLoopback($redirectUri)) {
            return StringHelper::isSame($registeredUri, $redirectUri);
        }
        if (false === $this->isAcceptable($registeredUri) || false === $this->isLoopback($registeredUri)) {
            return false;
        }

        return StringHelper::isSame($this->withoutPort($registeredUri), $this->withoutPort($redirectUri));
    }

    private function withoutPort(string $uri): string
    {
        $path = (string) parse_url($uri, PHP_URL_PATH);
        $query = parse_url($uri, PHP_URL_QUERY);

        return implode('', [
            (string) parse_url($uri, PHP_URL_SCHEME) |> strtolower(...),
            '://',
            (string) parse_url($uri, PHP_URL_HOST) |> strtolower(...),
            StringHelper::isEmpty($path) ? self::ROOT_PATH : $path,
            is_string($query) ? '?' . $query : '',
        ]);
    }
}
