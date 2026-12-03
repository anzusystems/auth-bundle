<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Configuration\McpOAuthConfiguration;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthTokenException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthTokenFacade;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthTokenResponseDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAccessTokenStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use AnzuSystems\AuthBundle\Tests\AbstractKernelTestCase;
use AnzuSystems\AuthBundle\Tests\Data\Fixtures\UserFixtures;
use AnzuSystems\AuthBundle\Tests\Data\HttpClient\McpOAuthClientMetadataMockClientCallback;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use AnzuSystems\AuthBundle\Tests\LogAssertionsTrait;
use Doctrine\DBAL\Connection;
use Redis;

final class McpOAuthTokenFacadeTest extends AbstractKernelTestCase
{
    use LogAssertionsTrait;

    private const string CODE = 'example-code';

    protected function setUp(): void
    {
        parent::setUp();

        $this->getEntityManager()->clear();
    }

    public function testConcurrentRotationKeepsTheGrant(): void
    {
        $tokens = $this->exchangeCode();
        $grant = $this->getGrantRepository()
            ->findOneByRefreshTokenHash(AbstractMcpOAuthGrant::hashToken($tokens->refreshToken));
        self::assertInstanceOf(AbstractMcpOAuthGrant::class, $grant);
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
                McpOAuthParameters::CLIENT_ID => [McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID],
            ]));
            self::fail('Expected ' . McpOAuthTokenException::class);
        } catch (McpOAuthTokenException $exception) {
            self::assertSame(McpOAuthException::ERROR_INVALID_GRANT, $exception->error);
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
        self::assertSame(AbstractMcpOAuthGrant::hashToken($tokens->refreshToken), $storedGrant[McpOAuthTestConfiguration::GRANT_COLUMN_REFRESH_TOKEN_HASH] ?? null);
        self::assertNull($storedGrant[McpOAuthTestConfiguration::GRANT_COLUMN_REVOKED_AT] ?? null);
        self::assertSame($accessTokenCount, $this->countAccessTokens());
        $this->assertInfoLoggedOnce(McpOAuthTokenFacade::LOG_MESSAGE_REFRESH_RACE_LOST, [
            'userId' => UserFixtures::TOKEN_MANAGER_ID,
            'clientId' => McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
            'grantId' => $grantId,
        ]);
    }

    public function testAccessTokenLivesForTheConfiguredLifetime(): void
    {
        $lifetime = self::getContainer()->get(McpOAuthConfiguration::class)->accessTokenLifetime;

        $tokens = $this->exchangeCode();

        self::assertSame($lifetime, $tokens->expiresIn);
        $ttl = $this->getRedis()->ttl(McpOAuthAccessTokenStore::KEY_PREFIX . AbstractMcpOAuthGrant::hashToken($tokens->accessToken));
        self::assertGreaterThan(0, $ttl);
        self::assertLessThanOrEqual($lifetime, $ttl);
    }

    private function exchangeCode(): McpOAuthTokenResponseDto
    {
        $code = self::CODE . (random_bytes(8) |> bin2hex(...));
        self::getContainer()->get(McpOAuthCodeStore::class)->create(
            codeHash: AbstractMcpOAuthGrant::hashToken($code),
            code: new McpOAuthCodeDto(
                clientId: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID,
                clientName: McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_NAME,
                redirectUri: McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI,
                codeChallenge: hash(algo: 'sha256', data: McpOAuthTestConfiguration::CODE_VERIFIER, binary: true)
                    |> base64_encode(...)
                    |> (static fn (string $encoded): string => rtrim(strtr(string: $encoded, from: '+/', to: '-_'), '=')),
                resource: McpOAuthTestConfiguration::RESOURCE,
                userId: UserFixtures::TOKEN_MANAGER_ID,
                tools: new McpOAuthConsentDto(),
            ),
        );

        return $this->getFacade()->issue(new McpOAuthParameters([
            McpOAuthParameters::GRANT_TYPE => [McpOAuthAuthorizationServerMetadataDto::GRANT_TYPE_AUTHORIZATION_CODE],
            McpOAuthParameters::CODE => [$code],
            McpOAuthParameters::REDIRECT_URI => [McpOAuthClientMetadataMockClientCallback::LOCALHOST_REDIRECT_URI],
            McpOAuthParameters::CLIENT_ID => [McpOAuthClientMetadataMockClientCallback::LOOPBACK_CLIENT_ID],
            McpOAuthParameters::CODE_VERIFIER => [McpOAuthTestConfiguration::CODE_VERIFIER],
        ]));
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

    private function getRedis(): Redis
    {
        return self::getContainer()->get(McpOAuthTestConfiguration::REDIS_SERVICE_ID);
    }
}
