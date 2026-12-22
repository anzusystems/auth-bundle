<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Data\Event;

use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use AnzuSystems\AuthBundle\Tests\Data\McpOAuth\McpOAuthTestConfiguration;
use Doctrine\Bundle\DoctrineBundle\Attribute\AsDoctrineListener;
use Doctrine\ORM\Event\PostLoadEventArgs;
use Doctrine\ORM\Events;
use RuntimeException;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Acts when a token is loaded or refreshed, so a revocation fails without a closed entity manager, or another process
 * revokes the token after it was loaded as active.
 */
#[AsDoctrineListener(event: Events::postLoad)]
final class PersonalAccessTokenLoadListener implements ResetInterface
{
    public const string FAILURE_MESSAGE = 'The token could not be loaded.';

    private bool $failing = false;
    private bool $revoking = false;

    public function postLoad(PostLoadEventArgs $args): void
    {
        $personalAccessToken = $args->getObject();
        if (false === $personalAccessToken instanceof AbstractPersonalAccessToken) {
            return;
        }
        if ($this->revoking) {
            $this->revoking = false;
            McpOAuthTestConfiguration::revokePersonalAccessToken($args->getObjectManager()->getConnection(), (int) $personalAccessToken->getId());
        }
        if ($this->failing) {
            $this->failing = false;

            throw new RuntimeException(self::FAILURE_MESSAGE);
        }
    }

    public function failOnLoad(): void
    {
        $this->failing = true;
    }

    public function revokeOnLoad(): void
    {
        $this->revoking = true;
    }

    public function reset(): void
    {
        $this->failing = false;
        $this->revoking = false;
    }
}
