<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthTokenException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthTokenResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\Contracts\AnzuApp;
use Doctrine\DBAL\Connection;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use Redis;

final class McpOAuthTokenFacadeTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    protected function setUp(): void
    {
        parent::setUp();

        $this->getEntityManager()->clear();
    }

    #[DataProvider('concurrentRefreshDataProvider')]
    public function testConcurrentRefreshKeepsTheGrant(string $clientId, string $redirectUri, string $expectedError): void
    {
        $tokens = $this->exchangeCode(clientId: $clientId, redirectUri: $redirectUri);
        $grant = $this->findGrantByRefreshToken($tokens->refreshToken);
        $grantId = (int) $grant->getId();
        $this->getDbalConnection()->update(
            table: McpOAuthTestConfiguration::GRANT_TABLE,
            data: [McpOAuthTestConfiguration::GRANT_COLUMN_LOCKING_VERSION => $grant->getLockingVersion() + 1],
            criteria: ['id' => $grantId],
        );
        $accessTokenCount = $this->countAccessTokens();

        try {
            $this->getFacade()->issue(new McpOAuthParameters([
                McpOAuthParameters::GRANT_TYPE => [McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_REFRESH_TOKEN],
                McpOAuthParameters::REFRESH_TOKEN => [$tokens->refreshToken],
                McpOAuthParameters::CLIENT_ID => [$clientId],
            ]));
            self::fail('Expected ' . McpOAuthTokenException::class);
        } catch (McpOAuthTokenException $exception) {
            self::assertSame($expectedError, $exception->error);
        } finally {
            self::getContainer()->get('doctrine')->resetManager();
        }

        $storedGrant = $this->getDbalConnection()->fetchAssociative(
            sprintf(
                'SELECT %s, %s FROM %s WHERE id = ?',
                McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_HASH,
                McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT,
                McpOAuthTestConfiguration::GRANT_TABLE,
            ),
            [$grantId],
        );
        self::assertSame(
            $this->createTokenHash(plainToken: $tokens->refreshToken, kind: McpTokenKind::RefreshToken),
            $storedGrant[McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_HASH] ?? null,
        );
        self::assertNull($storedGrant[McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT] ?? null);
        self::assertSame($accessTokenCount, $this->countAccessTokens());
        $this->assertInfoLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_REFRESH_RACE_LOST, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => $clientId,
            'grantId' => $grantId,
        ]);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function concurrentRefreshDataProvider(): iterable
    {
        yield 'rotation' => [
            McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI,
            McpOAuthException::ERROR_INVALID_GRANT,
        ];
        yield 'extension of the registered client' => [
            McpOAuthTestConfiguration::REGISTRATION_CLIENT_ID,
            McpOAuthTestConfiguration::REGISTRATION_REDIRECT_URI,
            McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE,
        ];
    }

    public function testAccessTokenLivesForTheConfiguredLifetime(): void
    {
        $lifetime = self::getContainer()->get(McpOAuthConfiguration::class)->accessTokenLifetime;

        $tokens = $this->exchangeCode();

        self::assertSame($lifetime, $tokens->expiresIn);
        self::assertEqualsWithDelta(
            AnzuApp::date()->getTimestamp() + $lifetime,
            $this->findGrantByRefreshToken($tokens->refreshToken)->getAccessTokenExpiresAt()?->getTimestamp(),
            5,
        );
    }

    private function exchangeCode(
        string $clientId = McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
        string $redirectUri = McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI,
    ): McpOAuthTokenResponseDto {
        $code = random_bytes(McpOAuthSecretFactory::SECRET_BYTES) |> bin2hex(...);
        self::getContainer()->get(McpOAuthCodeStore::class)->create(
            plainCode: $code,
            code: new McpOAuthCodeDto(
                clientId: $clientId,
                clientName: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME,
                redirectUri: $redirectUri,
                codeChallenge: McpOAuthTestConfiguration::createCodeChallenge(McpOAuthTestConfiguration::CODE_VERIFIER),
                resource: McpOAuthTestConfiguration::RESOURCE,
                userId: UserFixtures::TOKEN_MANAGER_ID,
                tools: new McpOAuthConsentDto(),
            ),
        );

        return $this->getFacade()->issue(new McpOAuthParameters([
            McpOAuthParameters::GRANT_TYPE => [McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE],
            McpOAuthParameters::CODE => [$code],
            McpOAuthParameters::REDIRECT_URI => [$redirectUri],
            McpOAuthParameters::CLIENT_ID => [$clientId],
            McpOAuthParameters::CODE_VERIFIER => [McpOAuthTestConfiguration::CODE_VERIFIER],
        ]));
    }

    private function findGrantByRefreshToken(string $refreshToken): AbstractMcpOAuthGrant
    {
        $selector = $this->getTokenUtil()->createPlainTokenFromValue(McpTokenKind::RefreshToken, $refreshToken)?->selector
            ?? throw new LogicException('The refresh token is not of the new format.');

        return $this->getGrantRepository()->findOneBySelector($selector)
            ?? throw new LogicException('No grant holds the refresh token.');
    }

    private function createTokenHash(string $plainToken, McpTokenKind $kind): string
    {
        $token = $this->getTokenUtil()->createPlainTokenFromValue($kind, $plainToken)
            ?? throw new LogicException('The token has no known format.');

        return $this->getTokenUtil()->createTokenHash($token, UserFixtures::TOKEN_MANAGER_ID);
    }

    private function countAccessTokens(): int
    {
        return $this->getRedis()->keys(McpOAuthAccessTokenStore::KEY_PREFIX . '*') |> count(...);
    }

    private function getFacade(): McpOAuthTokenFacade
    {
        return self::getContainer()->get(McpOAuthTokenFacade::class);
    }

    private function getGrantRepository(): McpOAuthGrantRepository
    {
        return self::getContainer()->get(McpOAuthGrantRepository::class);
    }

    private function getDbalConnection(): Connection
    {
        return self::getContainer()->get('doctrine.dbal.default_connection');
    }

    private function getTokenUtil(): McpTokenUtil
    {
        return self::getContainer()->get(McpTokenUtil::class);
    }

    private function getRedis(): Redis
    {
        return self::getContainer()->get(McpOAuthTestConfiguration::REDIS_SERVICE_ID);
    }
}
