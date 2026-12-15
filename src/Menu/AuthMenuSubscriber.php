<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Menu;

use Survos\AuthBundle\Service\AuthService;
use Survos\CloudflaredBundle\Service\Tunnel;
use Survos\MenuBundle\Attribute\AsMenuListener;
use Survos\MenuBundle\Event\MenuEvent;
use Survos\MenuBundle\MenuSlot;
use Survos\TablerBundle\Menu\MenuBuilderTrait;
use Survos\TablerBundle\Service\IconService;
use Survos\TablerBundle\Service\RouteAliasService;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\RouterInterface;

/**
 * Adds the auth-bundle routes (configured OAuth providers, login, register,
 * profile) to the admin navbar.
 *
 * SurvosTabler is an OPTIONAL dependency of this bundle, so this subscriber is
 * only registered when tabler's MenuBuilderTrait is present (see SurvosAuthBundle::
 * loadExtension). Each link self-removes when its route is absent, so the
 * submenu only shows what the app actually exposes.
 */
final class AuthMenuSubscriber
{
    use MenuBuilderTrait;

    public function __construct(
        protected readonly ?RouterInterface $router = null,
        protected readonly ?RouteAliasService $routeAliasService = null,
        protected readonly ?IconService $iconService = null,
        protected readonly ?AuthService $authService = null,
        private readonly ?Tunnel $tunnel = null,
        private readonly ?RequestStack $requestStack = null,
        private readonly ?string $productionUrlBase = null,
        private readonly ?Security $security = null,
    ) {
    }

    /** The account page (sign-in connections, password) in the signed-in user's menu, ahead of Logout. */
    #[AsMenuListener(MenuSlot::AUTH, priority: 10)]
    public function onAuthMenu(MenuEvent $event): void
    {
        if (null !== $this->security?->getUser()) {
            $this->add($event->getMenu(), 'auth_profile', label: 'Account and sign-ins', icon: 'profile');
        }
    }

    #[AsMenuListener(MenuSlot::ADMIN_NAVBAR_MENU)]
    public function onAdminNavbarMenu(MenuEvent $event): void
    {
        $submenu = $this->addSubmenu($event->getMenu(), 'Auth', icon: 'auth');

        // Configured OAuth clients first — they're high priority, so surface each
        // one directly instead of making the user hunt through the providers list.
        // The icon is the provider key, which resolves to a branded alias
        // (github -> tabler:brand-github, google -> tabler:brand-google, ...).
        foreach ($this->authService?->getOauthClientKeys() ?? [] as $clientKey) {
            $this->add(
                $submenu,
                'oauth_provider',
                ['providerKey' => $clientKey],
                label: ucfirst((string) $clientKey),
                icon: $clientKey,
            );
        }

        $this->add($submenu, 'oauth_providers', label: 'All Providers', icon: 'settings', dividerBefore: true);
        $this->add($submenu, 'oauth_profile', label: 'Profile', icon: 'profile');
        $this->add($submenu, 'auth_login', label: 'Login', icon: 'login');
        $this->add($submenu, 'auth_register', label: 'Register', icon: 'add_user');

        $currentHost = $this->requestStack?->getMainRequest()?->getHost();
        $dividerBefore = true;
        foreach ([
            'Open tunnel' => $this->tunnel?->url(),
            'Open live site' => $this->productionUrlBase,
        ] as $label => $url) {
            if (!$url || (null !== $currentHost && 0 === strcasecmp((string) parse_url($url, PHP_URL_HOST), $currentHost))) {
                continue;
            }

            $this->add($submenu, label: $label, uri: $url, external: true, dividerBefore: $dividerBefore)
                ->setLinkAttribute('rel', 'noopener noreferrer');
            $dividerBefore = false;
        }
    }
}
