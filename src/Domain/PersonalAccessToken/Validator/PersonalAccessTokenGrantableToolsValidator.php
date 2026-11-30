<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator;

use AnzuSystems\CommonBundle\Exception\ValidationException;

final readonly class PersonalAccessTokenGrantableToolsValidator
{
    public const string FIELD_READ_TOOLS = 'readTools';
    public const string FIELD_EXPLICIT_READ_TOOLS = 'explicitReadTools';
    public const string FIELD_WRITE_TOOLS = 'writeTools';

    /**
     * @param array<mixed>|null $readTools
     * @param array<mixed> $explicitReadTools
     * @param array<mixed> $writeTools
     * @param list<string> $grantableToolNames
     *
     * @throws ValidationException
     */
    public function validate(
        ?array $readTools,
        array $explicitReadTools,
        array $writeTools,
        array $grantableToolNames,
    ): void {
        $exception = new ValidationException();
        if ($this->hasUngrantableTool($readTools ?? [], $grantableToolNames)) {
            $exception->addFormattedError(self::FIELD_READ_TOOLS, ValidationException::ERROR_FIELD_INVALID);
        }
        if ($this->hasUngrantableTool($explicitReadTools, $grantableToolNames)) {
            $exception->addFormattedError(self::FIELD_EXPLICIT_READ_TOOLS, ValidationException::ERROR_FIELD_INVALID);
        }
        if ($this->hasUngrantableTool($writeTools, $grantableToolNames)) {
            $exception->addFormattedError(self::FIELD_WRITE_TOOLS, ValidationException::ERROR_FIELD_INVALID);
        }
        if (false === empty($exception->getFormattedErrors())) {
            throw $exception;
        }
    }

    /**
     * @param array<mixed> $tools
     * @param list<string> $grantableToolNames
     */
    private function hasUngrantableTool(array $tools, array $grantableToolNames): bool
    {
        return array_any(
            $tools,
            static fn (mixed $tool): bool => false === in_array(needle: $tool, haystack: $grantableToolNames, strict: true),
        );
    }
}
