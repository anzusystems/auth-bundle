<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Util;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;

final class McpTokenUtilTest extends AbstractKernelTestCase
{
    private const string TOKEN_PATTERN = '~^anzu_(pat|mat|mrt)_([0-9a-f]{16})_([0-9a-f]{64})$~';
    private const int TOKEN_LENGTH = 90;
    private const string SELECTOR = '0123456789abcdef';
    private const string SECRET = 'aa00bb11cc22dd33ee44ff5566778899aa00bb11cc22dd33ee44ff5566778899';
    private const int USER_ID = 10;
    private const int OTHER_USER_ID = 11;
    private const string RECORD_SECRET = 'example-request-id';
    private const string RECORD_PAYLOAD = '{"example":"payload"}';
    private const string HASH_KEY_ENV = 'AUTH_TOKEN_HASH_KEY';

    #[DataProvider('tokenKindDataProvider')]
    public function testCreateToken(McpTokenKind $kind, string $expectedPrefix): void
    {
        $selector = $this->getTokenUtil()->createSelector();

        $token = $this->getTokenUtil()->createToken($kind, $selector);

        self::assertMatchesRegularExpression(self::TOKEN_PATTERN, $token->value);
        self::assertSame(self::TOKEN_LENGTH, strlen($token->value));
        self::assertStringStartsWith($expectedPrefix, $token->value);
        self::assertSame($selector, $token->selector);
        self::assertSame(sprintf('%s%s_%s', $expectedPrefix, $selector, $token->secret), $token->value);
        self::assertFalse($token->isLegacy());
    }

    /**
     * @return iterable<string, array{McpTokenKind, string}>
     */
    public static function tokenKindDataProvider(): iterable
    {
        yield 'personal access token' => [McpTokenKind::PersonalAccessToken, 'anzu_pat_'];
        yield 'access token' => [McpTokenKind::AccessToken, 'anzu_mat_'];
        yield 'refresh token' => [McpTokenKind::RefreshToken, 'anzu_mrt_'];
    }

    #[DataProvider('plainTokenDataProvider')]
    public function testCreatePlainTokenFromValue(McpTokenKind $kind, string $value, ?McpPlainToken $expectedToken): void
    {
        self::assertEquals($expectedToken, $this->getTokenUtil()->createPlainTokenFromValue($kind, $value));
    }

    /**
     * @return iterable<string, array{McpTokenKind, string, McpPlainToken|null}>
     */
    public static function plainTokenDataProvider(): iterable
    {
        $newAccessToken = sprintf('anzu_mat_%s_%s', self::SELECTOR, self::SECRET);

        yield 'access token of the new format' => [
            McpTokenKind::AccessToken,
            $newAccessToken,
            new McpPlainToken(kind: McpTokenKind::AccessToken, value: $newAccessToken, secret: self::SECRET, selector: self::SELECTOR),
        ];
        yield 'access token of the old format' => [
            McpTokenKind::AccessToken,
            'anzu_mat_' . self::SECRET,
            new McpPlainToken(kind: McpTokenKind::AccessToken, value: 'anzu_mat_' . self::SECRET, secret: self::SECRET),
        ];
        yield 'seeded personal access token' => [
            McpTokenKind::PersonalAccessToken,
            'anzu_pat_example_sys_api_token',
            new McpPlainToken(kind: McpTokenKind::PersonalAccessToken, value: 'anzu_pat_example_sys_api_token', secret: 'example_sys_api_token'),
        ];
        yield 'access token with upper-case hex' => [McpTokenKind::AccessToken, sprintf('anzu_mat_%s_%s', self::SELECTOR, strtoupper(self::SECRET)), null];
        yield 'access token with a line feed' => [McpTokenKind::AccessToken, $newAccessToken . "\n", null];
        yield 'refresh token of the old format with a line feed' => [McpTokenKind::RefreshToken, 'anzu_mrt_' . self::SECRET . "\n", null];
        yield 'refresh token with the prefix of an access token' => [McpTokenKind::RefreshToken, $newAccessToken, null];
    }

    public function testTokenHashFollowsTheContract(): void
    {
        $token = $this->createPlainToken(McpTokenKind::RefreshToken);

        $hash = $this->getTokenUtil()->createTokenHash($token, self::USER_ID);

        self::assertSame(
            hash_hmac(algo: 'sha256', data: sprintf('refreshToken:%s:%d:%s', self::SELECTOR, self::USER_ID, self::SECRET), key: $this->getHashKey()),
            $hash,
        );
        self::assertTrue($this->getTokenUtil()->isTokenHashMatching(expectedHash: $hash, token: $token, userId: self::USER_ID));
        self::assertNotSame($hash, $this->getTokenUtil()->createTokenHash($token, self::OTHER_USER_ID));
        self::assertFalse($this->getTokenUtil()->isTokenHashMatching(expectedHash: $hash, token: $token, userId: self::OTHER_USER_ID));
        self::assertNotSame($hash, $this->getTokenUtil()->createTokenHash($this->createPlainToken(McpTokenKind::AccessToken), self::USER_ID));
    }

    public function testHmacDependsOnThePurpose(): void
    {
        $codeHash = $this->getTokenUtil()->createHmac(McpHmacPurpose::AuthorizationCode, self::SECRET);

        self::assertSame(hash_hmac(algo: 'sha256', data: 'authorizationCode:' . self::SECRET, key: $this->getHashKey()), $codeHash);
        self::assertNotSame($codeHash, $this->getTokenUtil()->createHmac(McpHmacPurpose::BrowserBinding, self::SECRET));
        self::assertTrue($this->getTokenUtil()->isHmacMatching(expectedHash: $codeHash, purpose: McpHmacPurpose::AuthorizationCode, value: self::SECRET));
        self::assertFalse($this->getTokenUtil()->isHmacMatching(expectedHash: $codeHash, purpose: McpHmacPurpose::Approval, value: self::SECRET));
        self::assertFalse($this->getTokenUtil()->isHmacMatching(expectedHash: $codeHash, purpose: McpHmacPurpose::AuthorizationCode, value: null));
    }

    #[DataProvider('recordSignatureDataProvider')]
    public function testRecordSignature(?string $signature, McpHmacPurpose $purpose, string $secret, string $payload, bool $expectedMatching): void
    {
        $signature ??= $this->getTokenUtil()->createRecordSignature(
            purpose: McpHmacPurpose::AuthorizationRequestRecord,
            secret: self::RECORD_SECRET,
            payload: self::RECORD_PAYLOAD,
        );

        self::assertSame(
            $expectedMatching,
            $this->getTokenUtil()->isRecordSignatureMatching(signature: $signature, purpose: $purpose, secret: $secret, payload: $payload),
        );
    }

    /**
     * @return iterable<string, array{string|null, McpHmacPurpose, string, string, bool}>
     */
    public static function recordSignatureDataProvider(): iterable
    {
        yield 'the signed record' => [null, McpHmacPurpose::AuthorizationRequestRecord, self::RECORD_SECRET, self::RECORD_PAYLOAD, true];
        yield 'another purpose' => [null, McpHmacPurpose::AuthorizationCodeRecord, self::RECORD_SECRET, self::RECORD_PAYLOAD, false];
        yield 'another secret' => [null, McpHmacPurpose::AuthorizationRequestRecord, 'another-request-id', self::RECORD_PAYLOAD, false];
        yield 'another payload' => [null, McpHmacPurpose::AuthorizationRequestRecord, self::RECORD_SECRET, '{"example":"changed"}', false];
    }

    private function createPlainToken(McpTokenKind $kind): McpPlainToken
    {
        return $this->getTokenUtil()->createPlainTokenFromValue($kind, sprintf('%s%s_%s', $kind->getPrefix(), self::SELECTOR, self::SECRET))
            ?? throw new LogicException('The token has no known format.');
    }

    private function getHashKey(): string
    {
        return (string) $_SERVER[self::HASH_KEY_ENV];
    }

    private function getTokenUtil(): McpTokenUtil
    {
        return self::getContainer()->get(McpTokenUtil::class);
    }
}
