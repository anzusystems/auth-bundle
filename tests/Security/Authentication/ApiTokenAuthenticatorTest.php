<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Tests\Security\Authentication;

use AnzuSystems\AuthBundle\Security\Authentication\ApiTokenAuthenticator;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class ApiTokenAuthenticatorTest extends TestCase
{
    public function testRequestWithoutTokenIsAnsweredLikeARejectedToken(): void
    {
        $authenticator = new ApiTokenAuthenticator();
        $request = Request::create('/api/sys/v1/job');

        $missing = $authenticator->start($request);
        $rejected = $authenticator->onAuthenticationFailure($request, new AuthenticationException());

        self::assertSame(Response::HTTP_UNAUTHORIZED, $missing->getStatusCode());
        self::assertSame($rejected->getContent(), $missing->getContent());
    }
}
