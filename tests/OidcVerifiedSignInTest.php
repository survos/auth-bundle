<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Tests;

use PHPUnit\Framework\TestCase;
use Survos\AuthBundle\Event\VerifiedEmailSignInEvent;
use Survos\AuthBundle\Service\OidcVerifiedSignIn;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

final class OidcVerifiedSignInTest extends TestCase
{
    public function testTheEventIsSentOnceAndOnlyForARememberedUser(): void
    {
        $dispatcher = new EventDispatcher();
        $sent = [];
        $dispatcher->addListener(VerifiedEmailSignInEvent::class, static function (VerifiedEmailSignInEvent $e) use (&$sent): void {
            $sent[] = $e->email;
        });
        $listener = new OidcVerifiedSignIn($dispatcher);
        $user = new InMemoryUser('a', null);
        $success = new LoginSuccessEvent($this->createStub(AuthenticatorInterface::class), new SelfValidatingPassport(new UserBadge('a', static fn () => $user)), $this->createStub(\Symfony\Component\Security\Core\Authentication\Token\TokenInterface::class), new Request(), null, 'main');

        $listener->onLoginSuccess($success);
        self::assertSame([], $sent);

        $listener->remember($user, 'authentik', 'a@example.org');
        $listener->onLoginSuccess($success);
        $listener->onLoginSuccess($success);
        self::assertSame(['a@example.org'], $sent);
    }
}
