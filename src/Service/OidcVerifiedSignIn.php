<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Service;

use Survos\AuthBundle\Event\VerifiedEmailSignInEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Sends VerifiedEmailSignInEvent for `oidc_login`: the claims are only seen while the user is resolved,
 * and the event must wait until the sign-in has succeeded.
 */
final class OidcVerifiedSignIn
{
    /** @var \WeakMap<UserInterface, array{string, string}> provider and email */
    private \WeakMap $pending;

    public function __construct(private readonly EventDispatcherInterface $dispatcher)
    {
        $this->pending = new \WeakMap();
    }

    public function remember(UserInterface $user, string $provider, string $email): void
    {
        $this->pending[$user] = [$provider, $email];
    }

    #[AsEventListener]
    public function onLoginSuccess(LoginSuccessEvent $event): void
    {
        $user = $event->getUser();
        if (!isset($this->pending[$user])) {
            return;
        }
        [$provider, $email] = $this->pending[$user];
        unset($this->pending[$user]);
        $this->dispatcher->dispatch(new VerifiedEmailSignInEvent($user, $email, $provider));
    }
}
