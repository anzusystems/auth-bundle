<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Checker;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningKeysUnavailableException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Resolver\GithubSecretScanningKeyResolver;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Psr\Cache\InvalidArgumentException;

final readonly class GithubSecretScanningSignatureChecker
{
    public const string HEADER_KEY_IDENTIFIER = 'Github-Public-Key-Identifier';
    public const string HEADER_SIGNATURE = 'Github-Public-Key-Signature';

    public function __construct(
        private GithubSecretScanningKeyResolver $keyResolver,
    ) {
    }

    /**
     * @throws GithubSecretScanningKeysUnavailableException
     * @throws InvalidArgumentException
     * @throws SerializerException
     */
    public function isValid(string $content, ?string $keyIdentifier, ?string $signature): bool
    {
        if (null === $keyIdentifier || null === $signature) {
            return false;
        }
        $derSignature = base64_decode($signature, true);
        $publicKey = $this->keyResolver->resolvePublicKey($keyIdentifier);
        if (false === $derSignature || null === $publicKey) {
            return false;
        }

        return 1 === openssl_verify(data: $content, signature: $derSignature, public_key: $publicKey, algorithm: OPENSSL_ALGO_SHA256);
    }
}
