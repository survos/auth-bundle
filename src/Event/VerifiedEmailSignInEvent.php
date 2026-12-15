<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Event;

use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Contracts\EventDispatcher\Event;

/**
 * Dispatched after a successful provider sign-in, only when the provider vouched for the email
 * (see VerifiedEmail). Listeners may treat the address as owned by the user, for example to
 * claim pending memberships or invitations made out to it. It is never dispatched for an
 * unverified email, so a listener needs no check of its own.
 */
final class VerifiedEmailSignInEvent extends Event
{
    public function __construct(
        public readonly UserInterface $user,
        public readonly string $email,
        public readonly string $provider,
    ) {
    }
}
