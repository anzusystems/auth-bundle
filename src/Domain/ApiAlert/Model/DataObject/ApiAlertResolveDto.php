<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\ApiAlert\Model\DataObject;

use AnzuSystems\AuthBundle\Domain\ApiAlert\Model\Enum\ApiAlertResolution;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\SerializerBundle\Attributes\Serialize;
use Symfony\Component\Validator\Constraints as Assert;

final class ApiAlertResolveDto
{
    // Null, not a default case: a body without resolution must fail, not resolve as ok.
    #[Serialize]
    #[Assert\NotNull(message: ValidationException::ERROR_FIELD_INVALID)]
    #[Assert\Choice(choices: [ApiAlertResolution::Ok, ApiAlertResolution::Disconnected], message: ValidationException::ERROR_FIELD_INVALID)]
    public ?ApiAlertResolution $resolution = null;

    #[Serialize]
    #[Assert\Length(max: AbstractApiAlert::NOTE_MAX_LENGTH, maxMessage: ValidationException::ERROR_FIELD_LENGTH_MAX)]
    public ?string $note = null {
        set => null === $value ? null : trim($value);
    }

    #[Serialize]
    public int $lockingVersion = 0;
}
