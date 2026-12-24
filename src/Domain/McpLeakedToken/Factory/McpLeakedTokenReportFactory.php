<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpLeakedToken\Factory;

use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Exception\McpLeakedTokenRequestException;
use AnzuSystems\AuthBundle\Domain\McpLeakedToken\Model\McpLeakedTokenReport;
use AnzuSystems\AuthBundle\Model\Enum\McpTokenKind;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use JsonException;

final readonly class McpLeakedTokenReportFactory
{
    private const array ALLOWED_URL_SCHEMES = ['http', 'https'];

    /**
     * @throws McpLeakedTokenRequestException
     */
    public function createFromPublicContent(string $content): McpLeakedTokenReport
    {
        if (strlen($content) > McpLeakedTokenReport::PUBLIC_CONTENT_MAX_BYTES) {
            throw new McpLeakedTokenRequestException();
        }
        $data = $this->decode($content);
        if (false === is_array($data) || array_is_list($data)) {
            throw new McpLeakedTokenRequestException();
        }

        return $this->createFromItem($data) ?? throw new McpLeakedTokenRequestException();
    }

    /**
     * @return list<McpLeakedTokenReport>
     *
     * @throws McpLeakedTokenRequestException
     */
    public function createAllFromGithubContent(string $content): array
    {
        $data = $this->decode($content);
        if (false === is_array($data) || false === array_is_list($data)) {
            throw new McpLeakedTokenRequestException();
        }
        $reports = [];
        foreach ($data as $item) {
            $report = is_array($item) ? $this->createFromItem($item) : null;
            if ($report instanceof McpLeakedTokenReport) {
                $reports[] = $report;
            }
        }

        return $reports;
    }

    /**
     * The JsonException is not passed on as the previous exception: its message can quote the body with the token.
     *
     * @throws McpLeakedTokenRequestException
     */
    private function decode(string $content): mixed
    {
        try {
            return json_decode(json: $content, associative: true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new McpLeakedTokenRequestException();
        }
    }

    /**
     * @param array<array-key, mixed> $item
     */
    private function createFromItem(array $item): ?McpLeakedTokenReport
    {
        $value = $item[McpLeakedTokenReport::FIELD_TOKEN] ?? null;
        $token = is_string($value) ? mb_trim($value) : '';
        if (StringHelper::isEmpty($token)
            || mb_strlen($token) > McpLeakedTokenReport::TOKEN_MAX_LENGTH
        ) {
            return null;
        }

        return new McpLeakedTokenReport(
            token: $token,
            source: $this->createText(
                value: $item[McpLeakedTokenReport::FIELD_SOURCE] ?? null,
                maxLength: McpLeakedTokenReport::SOURCE_MAX_LENGTH,
            ),
            url: $this->createUrl($item[McpLeakedTokenReport::FIELD_URL] ?? null),
        );
    }

    /**
     * Null also for a text with any token of this bundle: the source and the URL go to the logs and to the evidence of an alert.
     */
    private function createText(mixed $value, int $maxLength): ?string
    {
        if (false === is_string($value) || StringHelper::isEmpty($value) || $this->containsToken($value)) {
            return null;
        }

        return mb_substr(string: $value, start: 0, length: $maxLength);
    }

    /**
     * The URL is shown as a link, so only a web address is kept.
     */
    private function createUrl(mixed $value): ?string
    {
        $url = $this->createText($value, McpLeakedTokenReport::URL_MAX_LENGTH);
        if (null === $url) {
            return null;
        }
        $scheme = parse_url($url, PHP_URL_SCHEME);
        if (false === is_string($scheme) || false === in_array(needle: strtolower($scheme), haystack: self::ALLOWED_URL_SCHEMES, strict: true)) {
            return null;
        }

        return $url;
    }

    private function containsToken(string $text): bool
    {
        return array_any(
            McpTokenKind::cases(),
            fn (McpTokenKind $kind): bool => 0 !== preg_match($this->createPrefixPattern($kind), $text),
        );
    }

    /**
     * Matches a prefix with any of its characters percent-encoded. Decoding the text instead would hide the prefix of
     * %2anzu_pat_, where %2a becomes one character.
     */
    private function createPrefixPattern(McpTokenKind $kind): string
    {
        $characters = array_map(
            static fn (string $character): string => sprintf('(?:%s|%%%s)', preg_quote($character, '~'), bin2hex($character)),
            str_split($kind->getPrefix()),
        );

        return '~' . implode($characters) . '~i';
    }
}
