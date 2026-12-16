<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

final readonly class McpOAuthParameters
{
    public const string CLIENT_ID = 'client_id';
    public const string REDIRECT_URI = 'redirect_uri';
    public const string RESPONSE_TYPE = 'response_type';
    public const string CODE_CHALLENGE = 'code_challenge';
    public const string CODE_CHALLENGE_METHOD = 'code_challenge_method';
    public const string RESOURCE = 'resource';
    public const string SCOPE = 'scope';
    public const string STATE = 'state';
    public const string GRANT_TYPE = 'grant_type';
    public const string CODE = 'code';
    public const string CODE_VERIFIER = 'code_verifier';
    public const string REFRESH_TOKEN = 'refresh_token';

    /**
     * @param array<string, list<string>> $values
     */
    public function __construct(
        private array $values = [],
        public ?string $clientIp = null,
    ) {
    }

    public function findOne(string $name): ?string
    {
        return array_first($this->values[$name] ?? []);
    }

    public function isDuplicated(string $name): bool
    {
        return count($this->values[$name] ?? []) > 1;
    }

    public function hasDuplicates(): bool
    {
        return array_any($this->values, static fn (array $values): bool => count($values) > 1);
    }
}
