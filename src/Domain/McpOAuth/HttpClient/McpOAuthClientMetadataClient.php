<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\HttpClient;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthPageException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthClientMetadataDto;
use AnzuSystems\CommonBundle\Traits\SerializerAwareTrait;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use JsonException;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Throwable;

final class McpOAuthClientMetadataClient
{
    use SerializerAwareTrait;

    public const int TIMEOUT_SECONDS = 5;
    public const int MAX_DOCUMENT_BYTES = 5_120;
    public const string USER_AGENT = 'anzusystems-auth-bundle';
    public const string CONTENT_TYPE_JSON = 'application/json';

    private const string HEADER_ACCEPT = 'Accept';
    private const string HEADER_USER_AGENT = 'User-Agent';
    private const string HEADER_CONTENT_TYPE = 'content-type';
    private const string LOG_MESSAGE_FAILED = 'MCP OAuth client metadata document refused.';

    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly LoggerInterface $logger,
    ) {
    }

    /**
     * @throws McpOAuthPageException
     */
    public function fetchClientMetadata(string $url): McpOAuthClientMetadataDto
    {
        try {
            $response = $this->httpClient->request(method: Request::METHOD_GET, url: $url, options: [
                'max_redirects' => 0,
                'timeout' => self::TIMEOUT_SECONDS,
                'headers' => [
                    self::HEADER_ACCEPT => self::CONTENT_TYPE_JSON,
                    self::HEADER_USER_AGENT => self::USER_AGENT,
                ],
            ]);
            $statusCode = $response->getStatusCode();
            $contentType = $response->getHeaders(false)[self::HEADER_CONTENT_TYPE][0] ?? '';
            $content = $response->getContent(false);
        } catch (TransportExceptionInterface $exception) {
            throw $this->createRefusedException(url: $url, reason: 'transport error', previous: $exception);
        }
        if ($statusCode >= Response::HTTP_MULTIPLE_CHOICES) {
            throw $this->createRefusedException($url, sprintf('status %d', $statusCode));
        }
        if (false === str_starts_with(strtolower($contentType), self::CONTENT_TYPE_JSON)) {
            throw $this->createRefusedException($url, 'not JSON');
        }
        if (strlen($content) > self::MAX_DOCUMENT_BYTES) {
            throw $this->createRefusedException($url, 'too large');
        }

        try {
            $data = json_decode(json: $content, associative: true, flags: JSON_THROW_ON_ERROR);
            if (false === is_array($data)) {
                throw $this->createRefusedException($url, 'not a JSON object');
            }

            return $this->serializer->fromArray($data, McpOAuthClientMetadataDto::class);
        } catch (JsonException|SerializerException $exception) {
            throw $this->createRefusedException(url: $url, reason: 'invalid JSON', previous: $exception);
        }
    }

    private function createRefusedException(string $url, string $reason, ?Throwable $previous = null): McpOAuthPageException
    {
        $this->logger->warning(self::LOG_MESSAGE_FAILED, [
            'url' => $url,
            'reason' => $reason,
            'error' => $previous?->getMessage(),
        ]);

        return new McpOAuthPageException(McpOAuthPageError::UnsupportedClient, $previous);
    }
}
