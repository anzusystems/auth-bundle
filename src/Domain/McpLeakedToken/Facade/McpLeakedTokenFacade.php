<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Facade;

use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpConnectionRevocationCause;
use AnzuSystems\AuthBundle\Domain\McpConnection\Model\McpTokenLeak;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker\GithubSecretScanningSignatureChecker;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningKeysUnavailableException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningSignatureException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\McpLeakedTokenRequestException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Factory\McpLeakedTokenReportFactory;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\McpLeakedTokenReport;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\McpLeakedTokenCredentialResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Facade\McpOAuthGrantFacade;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Facade\PersonalAccessTokenFacade;
use AnzuSystems\AuthBundle\Model\Enum\McpLeakedTokenOrigin;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\AuthBundle\Model\McpPlainToken;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Domain\User\CurrentAnzuUserProvider;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Exception\EntityManagerClosed;
use Psr\Cache\InvalidArgumentException;
use RedisException;

/**
 * Every revocation is one write without a transaction: an error in the middle of a GitHub batch answers 5xx, GitHub
 * sends the batch again and the revoked connections are skipped.
 */
final readonly class McpLeakedTokenFacade
{
    public function __construct(
        private McpLeakedTokenReportFactory $reportFactory,
        private GithubSecretScanningSignatureChecker $signatureChecker,
        private McpLeakedTokenCredentialResolver $credentialResolver,
        private PersonalAccessTokenFacade $personalAccessTokenFacade,
        private McpOAuthGrantFacade $grantFacade,
        private CurrentAnzuUserProvider $currentUserProvider,
        private McpTokenUtil $tokenUtil,
        private EntityManagerInterface $entityManager,
    ) {
    }

    /**
     * @throws McpLeakedTokenRequestException
     * @throws RedisException
     */
    public function revokeFromPublicContent(string $content): void
    {
        $this->revoke(report: $this->reportFactory->createFromPublicContent($content), origin: McpLeakedTokenOrigin::Public);
    }

    /**
     * @throws McpLeakedTokenRequestException
     * @throws GithubSecretScanningSignatureException
     * @throws GithubSecretScanningKeysUnavailableException
     * @throws EntityManagerClosed when the alert of the previous token failed; a repeated report does the rest of the batch
     * @throws InvalidArgumentException
     * @throws RedisException
     * @throws SerializerException
     */
    public function revokeFromGithubContent(string $content, ?string $keyIdentifier, ?string $signature): void
    {
        if (strlen($content) > McpLeakedTokenReport::GITHUB_CONTENT_MAX_BYTES) {
            throw new McpLeakedTokenRequestException();
        }
        if (false === $this->signatureChecker->isValid(content: $content, keyIdentifier: $keyIdentifier, signature: $signature)) {
            throw new GithubSecretScanningSignatureException();
        }
        foreach ($this->reportFactory->createAllFromGithubContent($content) as $report) {
            if (false === $this->entityManager->isOpen()) {
                throw EntityManagerClosed::create();
            }
            $this->revoke(report: $report, origin: McpLeakedTokenOrigin::Github);
        }
    }

    /**
     * @throws RedisException
     */
    private function revoke(McpLeakedTokenReport $report, McpLeakedTokenOrigin $origin): void
    {
        $kind = McpTokenKind::createFromToken($report->token);
        $plainToken = null === $kind ? null : $this->tokenUtil->createPlainTokenFromValue($kind, $report->token);
        if (null === $plainToken) {
            return;
        }
        $leak = new McpTokenLeak(origin: $origin, tokenKind: $plainToken->kind, source: $report->source, url: $report->url);
        match ($plainToken->kind) {
            McpTokenKind::PersonalAccessToken => $this->revokePersonalAccessToken(token: $plainToken, leak: $leak),
            McpTokenKind::AccessToken, McpTokenKind::RefreshToken => $this->revokeGrant(token: $plainToken, leak: $leak),
        };
    }

    private function revokePersonalAccessToken(McpPlainToken $token, McpTokenLeak $leak): void
    {
        $personalAccessToken = $this->credentialResolver->resolvePersonalAccessToken($token);
        if (null === $personalAccessToken) {
            return;
        }
        $this->currentUserProvider->setCurrentUser($personalAccessToken->getUser());
        $this->personalAccessTokenFacade->revoke(personalAccessToken: $personalAccessToken, cause: McpConnectionRevocationCause::createLeak($leak));
    }

    /**
     * @throws RedisException
     */
    private function revokeGrant(McpPlainToken $token, McpTokenLeak $leak): void
    {
        $grant = $this->credentialResolver->resolveGrant($token);
        if (null === $grant) {
            return;
        }
        $this->currentUserProvider->setCurrentUser($grant->getUser());
        $this->grantFacade->revoke(grant: $grant, cause: McpConnectionRevocationCause::createLeak($leak));
    }
}
