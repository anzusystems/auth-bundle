<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Configuration;

use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use InvalidArgumentException;

/**
 * The options are checked on the first read, not in the constructor: a wrong key or format stops only the work with
 * tokens, while services that merely hold the token services still build.
 */
final class McpTokenConfiguration
{
    public const int MIN_TOKEN_HASH_KEY_LENGTH = 64;
    public const string TOKEN_HASH_KEY_PATH = 'anzu_systems_auth.personal_access_token.token_hash_key';
    public const string TOKEN_FORMAT_PATH = 'anzu_systems_auth.personal_access_token.token_format';

    public string $tokenHashKey {
        get => mb_strlen($this->configuredTokenHashKey) >= self::MIN_TOKEN_HASH_KEY_LENGTH
            ? $this->configuredTokenHashKey
            : throw new InvalidArgumentException(sprintf('The option "%s" must have at least %d characters.', self::TOKEN_HASH_KEY_PATH, self::MIN_TOKEN_HASH_KEY_LENGTH));
    }
    public McpTokenFormat $tokenFormat {
        get => McpTokenFormat::tryFrom($this->configuredTokenFormat)
            ?? throw new InvalidArgumentException(sprintf('The option "%s" must be one of "%s".', self::TOKEN_FORMAT_PATH, implode('", "', McpTokenFormat::values())));
    }

    public function __construct(
        private readonly string $configuredTokenHashKey,
        private readonly string $configuredTokenFormat,
    ) {
    }

    /**
     * An old access token is valid only with the old token format.
     */
    public function isRefusedLegacyAccessToken(McpPlainToken $token): bool
    {
        return $token->isLegacy()
            && $token->kind->is(McpTokenKind::AccessToken)
            && $this->tokenFormat->is(McpTokenFormat::New);
    }
}
