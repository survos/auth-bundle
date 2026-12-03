<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Security;

use Doctrine\ORM\EntityManagerInterface;
use Survos\AuthBundle\Service\OidcUserResolver;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\AttributesBasedUserProviderInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Stock user provider for Symfony's `oidc_login` (Keycloak, authentik, ...).
 *
 * Called by `oidc_login` with the OIDC subject and every claim, it hands them to OidcUserResolver:
 * the user is found by the subject stored under `survos_auth.oidc.provider_key` in its identifiers,
 * linked by email only when the provider says `email_verified: true`, or created. Called any other
 * way (session refresh, remember-me, switch_user, form_login sharing the provider), it looks the user
 * up by `identifier_property`, usually the email.
 *
 * Use it as the `provider` of `oidc_login` (the bundle does this when it configures the firewall), or
 * as the firewall's provider: `providers: { survos_oidc: { id: Survos\AuthBundle\Security\OidcUserProvider } }`.
 * Account status (inactive, banned) belongs in a user checker, not here.
 *
 * @implements AttributesBasedUserProviderInterface<UserInterface>
 */
final class OidcUserProvider implements AttributesBasedUserProviderInterface
{
    /**
     * @param class-string $userClass
     */
    public function __construct(
        private readonly OidcUserResolver $oidcUserResolver,
        private readonly EntityManagerInterface $entityManager,
        private readonly string $userClass,
        private readonly string $providerKey = 'authentik',
        private readonly string $identifierProperty = 'email',
    ) {
    }

    public function loadUserByIdentifier(string $identifier, array $attributes = []): UserInterface
    {
        $user = OidcUserResolver::isOidcLogin($attributes)
            ? $this->oidcUserResolver->resolve($this->providerKey, $attributes)
            : $this->entityManager->getRepository($this->userClass)->findOneBy([$this->identifierProperty => $identifier]);

        if (!$user instanceof UserInterface) {
            $e = new UserNotFoundException();
            $e->setUserIdentifier($identifier);
            throw $e;
        }

        return $user;
    }

    public function refreshUser(UserInterface $user): UserInterface
    {
        if (!$this->supportsClass($user::class)) {
            throw new UnsupportedUserException(\sprintf('Instances of "%s" are not supported.', $user::class));
        }

        return $this->loadUserByIdentifier($user->getUserIdentifier());
    }

    public function supportsClass(string $class): bool
    {
        return is_a($class, $this->userClass, true);
    }
}
