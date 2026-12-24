<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\HttpClient;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\GithubSecretScanningKeysUnavailableException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\GithubSecretScanningKeysDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\HttpClient\McpOAuthClientMetadataClient;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Throwable;

final class GithubSecretScanningClient
{
    use SerializerAwareTrait;

    public const string KEYS_URL = 'https://api.github.com/meta/public_keys/secret_scanning';
    public const int TIMEOUT_SECONDS = 5;
    public const string LOG_MESSAGE_FAILED = 'GitHub secret scanning keys unavailable.';

    private const string HEADER_ACCEPT = 'Accept';
    private const string HEADER_USER_AGENT = 'User-Agent';

    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly LoggerInterface $logger,
    ) {
    }

    /**
     * @throws GithubSecretScanningKeysUnavailableException
     */
    public function fetchKeys(): GithubSecretScanningKeysDto
    {
        try {
            $response = $this->httpClient->request(method: Request::METHOD_GET, url: self::KEYS_URL, options: [
                'max_redirects' => 0,
                'timeout' => self::TIMEOUT_SECONDS,
                'max_duration' => self::TIMEOUT_SECONDS,
                'headers' => [
                    self::HEADER_ACCEPT => McpOAuthClientMetadataClient::CONTENT_TYPE_JSON,
                    self::HEADER_USER_AGENT => McpOAuthClientMetadataClient::USER_AGENT,
                ],
            ]);
            $statusCode = $response->getStatusCode();
            if (Response::HTTP_OK !== $statusCode) {
                throw $this->createUnavailableException(sprintf('status %d', $statusCode));
            }

            return $this->serializer->deserialize($response->getContent(), GithubSecretScanningKeysDto::class);
        } catch (ExceptionInterface $exception) {
            throw $this->createUnavailableException(reason: 'transport error', previous: $exception);
        } catch (SerializerException $exception) {
            throw $this->createUnavailableException(reason: 'invalid JSON', previous: $exception);
        }
    }

    private function createUnavailableException(string $reason, ?Throwable $previous = null): GithubSecretScanningKeysUnavailableException
    {
        $this->logger->warning(self::LOG_MESSAGE_FAILED, [
            'reason' => $reason,
            'error' => $previous?->getMessage(),
        ]);

        return new GithubSecretScanningKeysUnavailableException();
    }
}
