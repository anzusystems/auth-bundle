<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Configuration;

use AnzuSystems\AuthBundle\Configuration\McpTokenConfiguration;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenFormat;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class McpTokenConfigurationTest extends TestCase
{
    public function testInvalidTokenHashKeyFailsOnRead(): void
    {
        $invalidKey = '#{app-token-hash-key}#';
        $configuration = new McpTokenConfiguration(configuredTokenHashKey: $invalidKey, configuredTokenFormat: McpTokenFormat::New->value);

        try {
            $configuration->tokenHashKey;
            self::fail('Expected ' . InvalidArgumentException::class);
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString(McpTokenConfiguration::TOKEN_HASH_KEY_PATH, $exception->getMessage());
            self::assertStringNotContainsString($invalidKey, $exception->getMessage());
        }
    }
}
