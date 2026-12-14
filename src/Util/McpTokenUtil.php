<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Util;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use Random\RandomException;

final readonly class McpTokenUtil
{
    public const int SELECTOR_BYTES = 8;
    public const int SELECTOR_LENGTH = self::SELECTOR_BYTES * 2;
    public const int SECRET_BYTES = 32;
    public const int SECRET_LENGTH = self::SECRET_BYTES * 2;

    private const string HASH_ALGORITHM = 'sha256';
    private const string NEW_FORMAT_PATTERN = '~^([0-9a-f]{' . self::SELECTOR_LENGTH . '})_([0-9a-f]{' . self::SECRET_LENGTH . '})\z~';
    private const string LEGACY_FORMAT_PATTERN = '~^[0-9a-f]{' . self::SECRET_LENGTH . '}\z~';
    private const string TOKEN_FORMAT = '%s%s_%s';
    private const string TOKEN_HASH_INPUT_FORMAT = '%s:%s:%d:%s';
    private const string HMAC_INPUT_FORMAT = '%s:%s';
    private const string RECORD_SIGNATURE_INPUT_FORMAT = '%s:%s:%s';

    public function __construct(
        private McpTokenConfiguration $configuration,
    ) {
    }

    /**
     * @throws RandomException
     */
    public function createSelector(): string
    {
        return random_bytes(self::SELECTOR_BYTES) |> bin2hex(...);
    }

    /**
     * @throws RandomException
     */
    public function createToken(McpTokenKind $kind, string $selector): McpPlainToken
    {
        $secret = $this->createSecret();

        return new McpPlainToken(
            kind: $kind,
            value: sprintf(self::TOKEN_FORMAT, $kind->getPrefix(), $selector, $secret),
            secret: $secret,
            selector: $selector,
        );
    }

    /**
     * @throws RandomException
     */
    public function createLegacyToken(McpTokenKind $kind): McpPlainToken
    {
        $secret = $this->createSecret();

        return new McpPlainToken(kind: $kind, value: $kind->getPrefix() . $secret, secret: $secret);
    }

    public function createPlainTokenFromValue(McpTokenKind $kind, string $value): ?McpPlainToken
    {
        if (false === str_starts_with($value, $kind->getPrefix())) {
            return null;
        }
        $rest = substr($value, strlen($kind->getPrefix()));
        if (1 === preg_match(pattern: self::NEW_FORMAT_PATTERN, subject: $rest, matches: $matches)) {
            return new McpPlainToken(kind: $kind, value: $value, secret: $matches[2], selector: $matches[1]);
        }
        // An old personal access token is anything after the prefix that is not the new format, a seeded one included.
        if ($kind->is(McpTokenKind::PersonalAccessToken) || 1 === preg_match(self::LEGACY_FORMAT_PATTERN, $rest)) {
            return new McpPlainToken(kind: $kind, value: $value, secret: $rest);
        }

        return null;
    }

    public function createTokenHash(McpPlainToken $token, int $userId): string
    {
        if ($token->isLegacy()) {
            return $this->createLegacyTokenHash($token);
        }

        return hash_hmac(
            algo: self::HASH_ALGORITHM,
            data: sprintf(self::TOKEN_HASH_INPUT_FORMAT, $token->kind->value, $token->selector, $userId, $token->secret),
            key: $this->configuration->tokenHashKey,
        );
    }

    public function createLegacyTokenHash(McpPlainToken $token): string
    {
        return hash(self::HASH_ALGORITHM, $token->value);
    }

    public function isTokenHashMatching(string $expectedHash, McpPlainToken $token, int $userId): bool
    {
        return hash_equals($expectedHash, $this->createTokenHash($token, $userId));
    }

    public function createHmac(McpHmacPurpose $purpose, string $value): string
    {
        return hash_hmac(
            algo: self::HASH_ALGORITHM,
            data: sprintf(self::HMAC_INPUT_FORMAT, $purpose->value, $value),
            key: $this->configuration->tokenHashKey,
        );
    }

    public function isHmacMatching(string $expectedHash, McpHmacPurpose $purpose, ?string $value): bool
    {
        return is_string($value) && hash_equals($expectedHash, $this->createHmac($purpose, $value));
    }

    public function createRecordSignature(McpHmacPurpose $purpose, string $secret, string $payload): string
    {
        return hash_hmac(
            algo: self::HASH_ALGORITHM,
            data: sprintf(self::RECORD_SIGNATURE_INPUT_FORMAT, $purpose->value, $secret, $payload),
            key: $this->configuration->tokenHashKey,
        );
    }

    public function isRecordSignatureMatching(?string $signature, McpHmacPurpose $purpose, string $secret, string $payload): bool
    {
        return is_string($signature)
            && hash_equals($this->createRecordSignature(purpose: $purpose, secret: $secret, payload: $payload), $signature);
    }

    /**
     * @throws RandomException
     */
    private function createSecret(): string
    {
        return random_bytes(self::SECRET_BYTES) |> bin2hex(...);
    }
}
