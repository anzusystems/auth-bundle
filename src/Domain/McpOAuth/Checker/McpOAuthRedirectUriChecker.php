<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Checker;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Configuration\McpOAuthRegisteredClient;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\CommonBundle\Helper\StringHelper;

final readonly class McpOAuthRedirectUriChecker
{
    public const string SCHEME_HTTPS = 'https';
    public const string SCHEME_HTTP = 'http';
    public const array LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];
    // One segment after the prefix: no "/", ".", "?", "%" or "#", so the address cannot leave the path of the prefix.
    public const string REGISTERED_CLIENT_SEGMENT_PATTERN = '~^[A-Za-z0-9_-]{1,128}\z~';

    private const string FRAGMENT_SEPARATOR = '#';
    private const string USERINFO_SEPARATOR = '@';
    private const string ROOT_PATH = '/';
    private const string FORBIDDEN_CHARACTER_PATTERN = '~[\x00-\x20\x7F]~';
    // parse_url() reads ":12ab" or ":+12" as a port; a port above 65535 already fails parse_url().
    private const string LOOPBACK_AUTHORITY_PATTERN = '~^http://(?:\[[^\]]+\]|[^/?:]+)(?::[1-9][0-9]{0,4})?(?:[/?]|$)~i';

    public function __construct(
        private McpOAuthConfiguration $configuration,
    ) {
    }

    public function isRegistered(McpOAuthClientMetadataDto $client, string $redirectUri): bool
    {
        if (false === $this->isAcceptable($redirectUri)) {
            return false;
        }
        $registeredClient = $this->configuration->findRegisteredClient($client->clientId);
        if ($registeredClient instanceof McpOAuthRegisteredClient) {
            return $this->isRegisteredClientRedirectUri(client: $registeredClient, redirectUri: $redirectUri);
        }

        return array_any(
            $client->redirectUris,
            fn (mixed $registeredUri): bool => is_string($registeredUri) && $this->isSame($registeredUri, $redirectUri),
        );
    }

    public function isAllowedForRegistration(McpOAuthRegisteredClient $client, string $redirectUri): bool
    {
        return $this->isAcceptable($redirectUri) && $this->isRegisteredClientRedirectUri(client: $client, redirectUri: $redirectUri);
    }

    public function isLoopback(string $redirectUri): bool
    {
        $host = parse_url($redirectUri, PHP_URL_HOST);

        return is_string($host) && in_array(needle: strtolower($host), haystack: self::LOOPBACK_HOSTS, strict: true);
    }

    private function isAcceptable(string $redirectUri): bool
    {
        if (str_contains($redirectUri, self::FRAGMENT_SEPARATOR)
            || str_contains($redirectUri, self::USERINFO_SEPARATOR)
            || 1 === preg_match(self::FORBIDDEN_CHARACTER_PATTERN, $redirectUri)
        ) {
            return false;
        }
        $scheme = parse_url($redirectUri, PHP_URL_SCHEME);
        $host = parse_url($redirectUri, PHP_URL_HOST);
        if (false === is_string($scheme) || false === is_string($host)) {
            return false;
        }
        if ($this->isLoopback($redirectUri)) {
            return StringHelper::isSame(strtolower($scheme), self::SCHEME_HTTP)
                && 1 === preg_match(self::LOOPBACK_AUTHORITY_PATTERN, $redirectUri);
        }

        return StringHelper::isSame(strtolower($scheme), self::SCHEME_HTTPS);
    }

    private function isRegisteredClientRedirectUri(McpOAuthRegisteredClient $client, string $redirectUri): bool
    {
        return str_starts_with($redirectUri, $client->redirectUriPrefix)
            && 1 === preg_match(self::REGISTERED_CLIENT_SEGMENT_PATTERN, substr($redirectUri, strlen($client->redirectUriPrefix)));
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
