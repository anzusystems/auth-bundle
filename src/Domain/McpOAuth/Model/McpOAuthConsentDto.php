<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Model;

use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\Constraints\PersonalAccessTokenTools;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use Symfony\Component\Validator\Constraints as Assert;

final class McpOAuthConsentDto
{
    /**
     * @var list<string>|null
     */
    #[Serialize]
    #[Assert\Unique(message: ValidationException::ERROR_FIELD_UNIQUE)]
    #[PersonalAccessTokenTools]
    public ?array $readTools = null;

    /**
     * @var list<string>
     */
    #[Serialize]
    #[Assert\Unique(message: ValidationException::ERROR_FIELD_UNIQUE)]
    #[PersonalAccessTokenTools(explicitTools: true)]
    public array $explicitReadTools = [];

    /**
     * @var list<string>
     */
    #[Serialize]
    #[Assert\Unique(message: ValidationException::ERROR_FIELD_UNIQUE)]
    #[PersonalAccessTokenTools(writeTools: true)]
    public array $writeTools = [];
}
