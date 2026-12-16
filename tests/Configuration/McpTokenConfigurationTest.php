<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Configuration;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class McpTokenConfigurationTest extends TestCase
{
    private const string VALID_KEY = 'example-token-hash-key-of-at-least-sixty-four-characters-0123456789';

    #[DataProvider('invalidTokenHashKeyDataProvider')]
    public function testInvalidTokenHashKeyFailsOnRead(string $tokenHashKey): void
    {
        $configuration = new McpTokenConfiguration(configuredTokenHashKey: $tokenHashKey, configuredTokenFormat: McpTokenFormat::New->value);

        try {
            $configuration->tokenHashKey;
            self::fail('Expected ' . InvalidArgumentException::class);
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString(McpTokenConfiguration::TOKEN_HASH_KEY_PATH, $exception->getMessage());
            if (StringHelper::isNotEmpty($tokenHashKey)) {
                self::assertStringNotContainsString($tokenHashKey, $exception->getMessage());
            }
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidTokenHashKeyDataProvider(): iterable
    {
        yield 'empty key' => [''];
        yield 'placeholder of a variable library that was not replaced' => ['#{app-token-hash-key}#'];
        yield '63 characters' => [str_repeat('k', 63)];
    }

    public function testKeyOf64CharactersIsRead(): void
    {
        $tokenHashKey = str_repeat('k', 64);

        $configuration = new McpTokenConfiguration(configuredTokenHashKey: $tokenHashKey, configuredTokenFormat: McpTokenFormat::New->value);

        self::assertSame($tokenHashKey, $configuration->tokenHashKey);
    }

    #[DataProvider('invalidTokenFormatDataProvider')]
    public function testInvalidTokenFormatFailsOnRead(string $tokenFormat): void
    {
        $configuration = new McpTokenConfiguration(configuredTokenHashKey: self::VALID_KEY, configuredTokenFormat: $tokenFormat);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(McpTokenConfiguration::TOKEN_FORMAT_PATH);

        $configuration->tokenFormat;
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidTokenFormatDataProvider(): iterable
    {
        yield 'empty format' => [''];
        yield 'upper case' => ['NEW'];
        yield 'unknown format' => ['x'];
    }

    #[DataProvider('tokenFormatDataProvider')]
    public function testTokenFormat(string $tokenFormat, McpTokenFormat $expectedFormat): void
    {
        $configuration = new McpTokenConfiguration(configuredTokenHashKey: self::VALID_KEY, configuredTokenFormat: $tokenFormat);

        self::assertSame($expectedFormat, $configuration->tokenFormat);
    }

    /**
     * @return iterable<string, array{string, McpTokenFormat}>
     */
    public static function tokenFormatDataProvider(): iterable
    {
        yield 'old' => ['old', McpTokenFormat::Old];
        yield 'new' => ['new', McpTokenFormat::New];
    }
}
