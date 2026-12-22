<?php

declare(strict_types=1);

namespace Survos\AuthBundle;

use Survos\AuthBundle\Command\UserCreateCommand;
use Survos\AuthBundle\Controller\LoginController;
use Survos\AuthBundle\Controller\OAuthController;
use Survos\AuthBundle\Controller\ProfileController;
use Survos\AuthBundle\Controller\RegisterController;
use Survos\AuthBundle\Security\Authenticator;
use Survos\AuthBundle\Security\DevAutoLoginAuthenticator;
use Survos\AuthBundle\Service\AuthService;
use Survos\AuthBundle\Twig\Components\OAuth;
use Survos\AuthBundle\Twig\TwigExtension;
use Survos\Kit\AbstractSurvosBundle;
use Survos\Kit\Traits\HasConfigurableRoutes;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Reference;

// Symfony\Component\HttpKernel\Bundle\Bundle <-- Flex auto-registration marker (see Survos\Kit\AbstractSurvosBundle)
class SurvosAuthBundle extends AbstractSurvosBundle
{
    use HasConfigurableRoutes;

    private bool $oauthEnabled = false;

    protected string $extensionAlias = 'survos_auth';

    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        $this->addRouteLoaderCompilerPass($container);
    }

    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        // MUST come first: AbstractSurvosBundle::loadExtension() is what scans src/Command/,
        // src/Controller/ and friends and registers them autowired+autoconfigured. Overriding
        // this method without chaining silently skips that scan — the bundle boots, its
        // explicitly-registered services work, and #[AsCommand] classes simply never exist.
        // That is why survos:user:create was missing from bin/console while the bundle was
        // otherwise healthy. build() already chained; this one did not.
        parent::loadExtension($config, $container, $builder);

        $hasOAuth = $this->oauthEnabled;
        if (!$hasOAuth && !empty($config['providers'])) {
            throw new \LogicException(AuthService::OAUTH_REQUIRED);
        }

        $this->captureRouteConfig($config);
        $this->registerRouteLoader($builder);

        $builder->setParameter('survos_auth.providers', $config['providers'] ?? []);
        $builder->setParameter('survos_auth.production_url_base', $config['production_url_base'] ?? null);

        // Dev auto-login. Always registered, because security.yaml names it in a when@dev firewall
        // and a named service that is missing fails the whole container: gating its EXISTENCE on
        // debug made every `APP_ENV=dev --no-debug` CLI run uncompilable, though no command ever
        // authenticates (harvest, 2026-10-11). Whether it acts is decided by $enabled instead: only
        // when a user is configured AND the kernel is in debug. Otherwise supports() is always
        // false, so prod, or an empty DEV_AUTO_LOGIN_USER, gets an authenticator that never matches.
        $devAutoLogin = trim((string) ($config['dev_auto_login'] ?? ''));
        $builder->autowire(DevAutoLoginAuthenticator::class)
            ->setArgument('$userIdentifier', $devAutoLogin)
            ->setArgument('$logger', new Reference('logger', ContainerInterface::NULL_ON_INVALID_REFERENCE))
            ->setArgument('$enabled', '' !== $devAutoLogin && $builder->getParameter('kernel.debug'))
            ->setPublic(false);

        $serviceId = 'survos_auth.base_service';
        $container->services()->alias(AuthService::class, $serviceId);
        $builder->autowire($serviceId, AuthService::class)
            ->setArgument('$userClass', $config['user_class'])
            ->setArgument('$clientRegistry', $hasOAuth ? new Reference('knpu.oauth2.registry') : null)
            ->setArgument('$authenticator', $hasOAuth ? new Reference(Authenticator::class) : null)
            ->setArgument('$logger', new Reference('logger', ContainerInterface::NULL_ON_INVALID_REFERENCE))
            ->setArgument('$config', $config)
//            ->setArgument('$entityManager', new Reference('doctrine.orm.entity_manager'))
//            ->setArgument('$registry', new Reference('doctrine'))
//            ->setArgument('$provider', new Reference('security.user_providers'))
            ->setPublic(true)
        ;

        if ([] !== $config['resources']) {
            $builder->register(Security\ResourceUserProvider::class);
        }

        // the social media login buttons
        foreach ([
            OAuth::class,
            Twig\Components\Login::class,
            Twig\Components\Register::class,
            Twig\Components\Profile::class,
        ] as $componentClass) {
            $builder->register($componentClass)
                ->setAutowired(true)
                ->setAutoconfigured(true);
        }

        $builder->autowire(Service\VerifiedEmail::class)
            ->setArgument('$enabled', $config['link_verified_email']);
        $builder->autowire(Service\OAuthUserResolver::class)
            ->setArgument('$userClass', $config['user_class']);
        $builder->autowire(Service\OidcVerifiedSignIn::class)
            ->setAutoconfigured(true);
        $builder->autowire(Service\OidcUserResolver::class)
            ->setArgument('$userClass', $config['user_class']);
        $builder->autowire(Security\OidcUserProvider::class)
            ->setArgument('$userClass', $config['user_class'])
            ->setArgument('$providerKey', $config['oidc']['provider_key'])
            ->setArgument('$identifierProperty', $config['oidc']['identifier_property']);

        if ($hasOAuth) {
            $builder->autowire(Authenticator::class)
                ->setAutowired(true)
                ->setAutoconfigured(true)
                ->setArgument('$clientRegistry', new Reference('knpu.oauth2.registry'))
                ->setArgument('$router', new Reference('router'))
                ->setArgument('$newUserRedirectRoute', $config['new_user_redirect_route'])
                ->setArgument('$loginRoute', $config['login_route'])
            ;
        }

        // SurvosTabler is optional; only wire the admin-navbar menu when it's installed.
        if (trait_exists(\Survos\TablerBundle\Menu\MenuBuilderTrait::class)) {
            $container->services()
                ->set(Menu\AuthMenuSubscriber::class)
                ->arg('$tunnel', new Reference(\Survos\CloudflaredBundle\Service\Tunnel::class, ContainerInterface::NULL_ON_INVALID_REFERENCE))
                ->arg('$productionUrlBase', $config['production_url_base'])
                ->autowire()
                ->autoconfigure();
        }

        $definition = $builder
            ->autowire('survos.auth_twig', TwigExtension::class)
            ->addTag('twig.extension');
        //        $definition->setArgument('$seed', $config['seed']);
        //        $definition->setArgument('$prefix', $config['function_prefix']);

        $builder->autowire(UserCreateCommand::class)
            ->setArgument('$passwordEncoder', new Reference('security.user_password_hasher'))
            ->setArgument('$userProvider', new Reference('security.user_providers'))
            ->setArgument('$eventDispatcher', new Reference('event_dispatcher'))
            ->setArgument('$entityManager', new Reference('doctrine.orm.entity_manager'))
            ->addTag('console.command')
        ;

        // (icons configured via prependExtension)

        $definition = $builder->autowire(OAuthController::class)
            ->setAutowired(true)
            ->setAutoconfigured(true) // avoid setContainer() injection
//            ->setArgument('$authService', new Reference($serviceId))
//            ->setArgument('$userAuthenticator', new Reference('security.user_authenticator'))
//            ->setArgument('$logger', new Reference('logger', ContainerInterface::NULL_ON_INVALID_REFERENCE))
            ->setPublic(true);

        foreach ([LoginController::class, RegisterController::class, ProfileController::class] as $controllerClass) {
            $builder->autowire($controllerClass)
                ->setAutowired(true)
                ->setAutoconfigured(true)
                ->setPublic(true)
            ;
        }
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $children = $definition->rootNode()->children();
        $this->addRouteOptions($children, '/auth');
        $children
            ->arrayNode('authorities')->useAttributeAsKey('name')->arrayPrototype()->children()
                ->stringNode('issuer')->isRequired()->cannotBeEmpty()->end()
                ->booleanNode('enforce_at_jwt_type')->defaultTrue()
                    ->info('Require access tokens typed "at+jwt" (RFC 9068). Keycloak types its access tokens "JWT": set false for a Keycloak authority.')
                ->end()
            ->end()->end()->end()
            ->arrayNode('resources')->useAttributeAsKey('name')->arrayPrototype()->children()
                ->booleanNode('enabled')->defaultTrue()->end()
                ->stringNode('authority')->isRequired()->cannotBeEmpty()->end()
                ->stringNode('path')->isRequired()->cannotBeEmpty()->end()
                ->stringNode('resource')->isRequired()->cannotBeEmpty()->end()
                ->arrayNode('audiences')->isRequired()->requiresAtLeastOneElement()->stringPrototype()->cannotBeEmpty()->end()->end()
                ->arrayNode('required_scopes')->isRequired()->requiresAtLeastOneElement()->stringPrototype()->cannotBeEmpty()->end()->end()
            ->end()->end()->end()
            ->arrayNode('providers')
                ->useAttributeAsKey('name')
                ->arrayPrototype()
                    ->children()
                        ->scalarNode('type')->defaultNull()->end()
                        ->scalarNode('client_id')->defaultNull()->end()
                        ->scalarNode('client_secret')->defaultNull()->end()
                        ->arrayNode('scopes')->scalarPrototype()->end()->end()
                        ->scalarNode('redirect_route')->defaultNull()->end()
                        ->arrayNode('redirect_params')->scalarPrototype()->end()->end()
                        ->booleanNode('use_state')->defaultNull()->end()
                    ->end()
                ->end()
            ->end()
            ->arrayNode('oidc')
                ->info('Browser single sign-on with Symfony 8.2\'s native oidc_login (Authentik at auth.survos.com; Keycloak works too). When enabled, the bundle adds oidc_login to "firewall", using OidcUserProvider. Without issuer and client_id it uses the shared survos-dev client in the dev and test environments, and %env(OIDC_ISSUER)%, %env(OIDC_CLIENT_ID)%, %env(OIDC_CLIENT_SECRET)% everywhere else: production never falls back to the dev client.')
                ->addDefaultsIfNotSet()
                ->children()
                    ->booleanNode('enabled')->defaultFalse()->info('Add oidc_login to the firewall. Setting an issuer enables it too.')->end()
                    ->scalarNode('issuer')->defaultNull()->info('OIDC issuer URL, e.g. https://auth.survos.com/application/o/<slug>/. Null: the survos-dev client in dev/test, %env(OIDC_ISSUER)% elsewhere.')->end()
                    ->scalarNode('client_id')->defaultNull()->info('Null: survos-dev in dev/test, %env(OIDC_CLIENT_ID)% elsewhere.')->end()
                    ->scalarNode('client_secret')->defaultNull()->info('Sent as client_secret_basic. Null with an explicit client_id: a public client using PKCE only. Null without one: %env(OIDC_CLIENT_SECRET)% outside dev/test.')->end()
                    ->arrayNode('scopes')->scalarPrototype()->end()->defaultValue(['openid', 'email', 'profile'])->end()
                    ->scalarNode('provider_key')->defaultValue('authentik')->cannotBeEmpty()->info('Key of the OIDC subject in the user\'s identifiers, e.g. "authentik" or "keycloak".')->end()
                    ->scalarNode('identifier_property')->defaultValue('email')->cannotBeEmpty()->info('User property OidcUserProvider looks users up by outside oidc_login (session refresh, remember-me).')->end()
                    ->scalarNode('firewall')->defaultValue('main')->cannotBeEmpty()->info('Existing firewall to add oidc_login to.')->end()
                    ->booleanNode('refresh_access_token')->defaultFalse()->end()
                    ->booleanNode('enable_end_session')->defaultFalse()->end()
                    ->booleanNode('backchannel_logout')->defaultFalse()->end()
                ->end()
            ->end()
            ->booleanNode('link_verified_email')->defaultTrue()->info('Sign-in with a provider that verified the email (Google; GitHub with the user:email scope) connects to the account with that email instead of refusing.')->end()
            ->scalarNode('login_route')->defaultValue('app_login')->end()
            ->scalarNode('new_user_redirect_route')->defaultValue('oauth_profile')->end()
            ->scalarNode('production_url_base')->defaultNull()->end()
            ->scalarNode('user_provider')->defaultValue(null)->end()
            ->scalarNode('user_class')->defaultValue('App\\Entity\\User')->end()
            ->scalarNode('dev_auto_login')
                ->defaultNull()
                ->info('User identifier (usually an email) to auto-authenticate as. Registers DevAutoLoginAuthenticator, which must then be listed in a when@dev firewall\'s custom_authenticators. Ignored entirely outside debug mode — there is no production code path. Point it at an env var so it can be switched off without editing security.yaml.')
            ->end()
        ->end();
    }

    /** Project opt-in resource and OIDC login configuration onto Symfony's native security implementation. */
    private function prependSecurity(ContainerBuilder $builder): void
    {
        $extension = $this->getContainerExtension();
        $config = (new \Symfony\Component\Config\Definition\Processor())->processConfiguration(
            $extension->getConfiguration([], $builder),
            $builder->getExtensionConfig($this->extensionAlias),
        );
        $security = $this->resourceSecurity($config, $builder);
        $security = $this->oidcLoginSecurity($config, $builder, $security);
        if (null !== $security) {
            $builder->prependExtensionConfig('security', $security);
        }
    }

    /**
     * Add oidc_login to an existing firewall of the application.
     *
     * The firewall is repeated, empty, in the application's order: a firewall first named by a prepended
     * config is matched first, so naming only "main" would put it ahead of the "dev" firewall.
     */
    private function oidcLoginSecurity(array $config, ContainerBuilder $builder, ?array $security): ?array
    {
        $oidc = $this->resolveOidcClient($config['oidc'], (string) ($builder->hasParameter('kernel.environment') ? $builder->getParameter('kernel.environment') : 'prod'));
        if (null === $oidc) {
            return $security;
        }
        if (!class_exists(\Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\OidcLoginFactory::class)) {
            throw new \LogicException('survos_auth.oidc requires Symfony Security 8.2+, which ships oidc_login. Run "composer require symfony/security-bundle:^8.2".');
        }
        self::requireJwtLibrary('survos_auth.oidc');

        $firewalls = [];
        foreach ($builder->getExtensionConfig('security') as $securityConfig) {
            foreach (array_keys($securityConfig['firewalls'] ?? []) as $name) {
                $firewalls[$name] = [];
            }
        }
        $name = $oidc['firewall'];
        if (!array_key_exists($name, $firewalls)) {
            throw new \InvalidArgumentException(sprintf('survos_auth.oidc.firewall "%s" is not a firewall of security.yaml.', $name));
        }

        $login = [
            'provider_uri' => $oidc['issuer'],
            'client_id' => $oidc['client_id'],
            'client_authentication' => null === $oidc['client_secret'] ? ['none' => true] : ['client_secret_basic' => $oidc['client_secret']],
            'scope' => $oidc['scopes'],
            'provider' => 'survos_oidc',
        ];
        if ($oidc['refresh_access_token']) {
            $login['refresh_access_token'] = true;
        }
        if ($oidc['enable_end_session']) {
            $login['enable_end_session'] = true;
        }
        if ($oidc['backchannel_logout']) {
            $login['backchannel_logout'] = true;
        }
        $firewalls[$name] = ['oidc_login' => $login];

        $security ??= [];
        $security['providers']['survos_oidc'] = ['id' => Security\OidcUserProvider::class];
        $security['firewalls'] = ($security['firewalls'] ?? []) + $firewalls;

        return $security;
    }

    /** The shared Authentik client every app uses in dev and test: public, PKCE, no secret to distribute. */
    public const SURVOS_DEV_OIDC_ISSUER = 'https://auth.survos.com/application/o/survos-dev/';
    public const SURVOS_DEV_OIDC_CLIENT_ID = 'survos-dev';
    /** Environments that may fall back to the survos-dev client. Never prod. */
    public const SURVOS_DEV_OIDC_ENVIRONMENTS = ['dev', 'test'];

    /**
     * The client oidc_login uses, or null when OIDC login is off.
     *
     * An app that names neither issuer nor client gets the shared survos-dev client in dev and test, and
     * its own client from OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET in every other environment.
     */
    private function resolveOidcClient(array $oidc, string $environment): ?array
    {
        $issuer = '' === $oidc['issuer'] ? null : $oidc['issuer'];
        $clientId = '' === $oidc['client_id'] ? null : $oidc['client_id'];
        if (!$oidc['enabled'] && null === $issuer) {
            return null;
        }
        if ((null === $issuer) !== (null === $clientId)) {
            throw new \InvalidArgumentException('Set both survos_auth.oidc.issuer and survos_auth.oidc.client_id, or neither (the survos-dev client in dev/test, OIDC_ISSUER/OIDC_CLIENT_ID/OIDC_CLIENT_SECRET elsewhere).');
        }
        if (null === $issuer) {
            if (\in_array($environment, self::SURVOS_DEV_OIDC_ENVIRONMENTS, true)) {
                [$issuer, $clientId, $oidc['client_secret']] = [self::SURVOS_DEV_OIDC_ISSUER, self::SURVOS_DEV_OIDC_CLIENT_ID, null];
            } else {
                [$issuer, $clientId] = ['%env(OIDC_ISSUER)%', '%env(OIDC_CLIENT_ID)%'];
                $oidc['client_secret'] ??= '%env(OIDC_CLIENT_SECRET)%';
            }
        }

        return ['issuer' => $issuer, 'client_id' => $clientId] + $oidc;
    }

    /** web-token/jwt-library is only suggested: fail at compile time, with the fix, when a config needs it. */
    private static function requireJwtLibrary(string $option): void
    {
        if (!class_exists(\Jose\Component\Core\AlgorithmManager::class)) {
            throw new \LogicException(sprintf('%s needs web-token/jwt-library to verify tokens. Run "composer require web-token/jwt-library".', $option));
        }
    }

    private function resourceSecurity(array $config, ContainerBuilder $builder): ?array
    {
        if ([] === $config['resources']) {
            return null;
        }
        $resources = array_filter($config['resources'], static fn (array $resource): bool => $resource['enabled']);
        if ([] === $resources) {
            return null;
        }
        if (!class_exists(\Symfony\Component\Security\Http\Authorization\OAuth2ScopeVoter::class)) {
            throw new \LogicException('survos_auth.resources requires Symfony Security 8.2+. Run "composer require symfony/security-bundle:^8.2".');
        }
        self::requireJwtLibrary('survos_auth.resources');

        $security = ['providers' => ['survos_resource' => ['id' => Security\ResourceUserProvider::class]], 'firewalls' => [], 'access_control' => []];
        foreach ($resources as $name => $resource) {
            if (!isset($config['authorities'][$resource['authority']])) {
                throw new \InvalidArgumentException(sprintf('Unknown authority "%s" for resource "%s".', $resource['authority'], $name));
            }
            // Trust boundaries and routes are resolved at compile time, never from request headers.
            $issuer = $builder->resolveEnvPlaceholders($config['authorities'][$resource['authority']]['issuer'], true);
            $uri = $builder->resolveEnvPlaceholders($resource['resource'], true);
            foreach ([$issuer, $uri] as $url) {
                $parts = parse_url($url);
                if (false === $parts || 'https' !== ($parts['scheme'] ?? null) || empty($parts['host'])
                    || isset($parts['user']) || isset($parts['query']) || isset($parts['fragment'])) {
                    throw new \InvalidArgumentException('Auth issuer and resource must be absolute HTTPS URLs without credentials, query or fragment.');
                }
            }
            $path = $resource['path'];
            if (!str_starts_with($path, '/') || $path !== parse_url($uri, PHP_URL_PATH)) {
                throw new \InvalidArgumentException('A protected resource path must match the path of its canonical resource URL.');
            }
            foreach ($resource['required_scopes'] as $scope) {
                if (!preg_match('/^[\x21\x23-\x27\x2A-\x5B\x5D-\x7E]+$/D', $scope)) {
                    throw new \InvalidArgumentException('Scopes must be individual OAuth scope tokens without parentheses.');
                }
            }
            $security['firewalls'][$name] = [
                'pattern' => '^'.preg_quote($path, '#').'$',
                'stateless' => true,
                'provider' => 'survos_resource',
                'access_token' => [
                    'token_extractors' => ['header'],
                    'token_handler' => ['oidc' => [
                        'issuers' => [$issuer],
                        'audience' => $resource['audiences'],
                        'algorithms' => ['RS256'],
                        'enforce_at_jwt_type' => $config['authorities'][$resource['authority']]['enforce_at_jwt_type'],
                        'discovery' => ['base_uri' => [rtrim($issuer, '/').'/'], 'check_issuer' => [rtrim($issuer, '/').'/' => $issuer]],
                    ]],
                    'resource_metadata' => [
                        'resource' => $uri,
                        'authorization_servers' => [$issuer],
                        'scopes_supported' => $resource['required_scopes'],
                    ],
                ],
            ];
            $security['access_control'][] = ['path' => '^'.preg_quote('/.well-known/oauth-protected-resource'.$path, '#').'$', 'roles' => 'PUBLIC_ACCESS'];
            $security['access_control'][] = ['path' => '^'.preg_quote($path, '#').'$', 'roles' => 'OAUTH2_SCOPE('.implode(' ', $resource['required_scopes']).')'];
        }

        return $security;
    }

    // (removed duplicate loadExtension; logic is in the main method above)

    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $this->prependSecurity($builder);

        // Only prepend sees all registered extensions. Symfony isolates each bundle during load.
        $this->oauthEnabled = $builder->hasExtension('knpu_oauth2_client');
        if ($this->oauthEnabled) {
            $providers = [];
            foreach ($builder->getExtensionConfig($this->extensionAlias) as $config) {
                if (!isset($config['providers']) || !is_array($config['providers'])) {
                    continue;
                }

                foreach ($config['providers'] as $provider => $providerConfig) {
                    if (!is_array($providerConfig)) {
                        continue;
                    }

                    $providers[$provider] = array_merge($providers[$provider] ?? [], $providerConfig);
                }
            }

            if ([] !== $providers) {
                $clients = [];
                foreach ($providers as $provider => $providerConfig) {
                    if (!array_key_exists('client_id', $providerConfig) || !array_key_exists('client_secret', $providerConfig)) {
                        continue;
                    }

                    $clients[$provider] = [
                        'type' => $providerConfig['type'] ?? $provider,
                        'client_id' => $providerConfig['client_id'],
                        'client_secret' => $providerConfig['client_secret'],
                        'redirect_route' => $providerConfig['redirect_route'] ?? 'oauth_connect_check',
                        'redirect_params' => $providerConfig['redirect_params'] ?? ['clientKey' => $provider],
                    ];

                    if (array_key_exists('use_state', $providerConfig) && null !== $providerConfig['use_state']) {
                        $clients[$provider]['use_state'] = (bool) $providerConfig['use_state'];
                    }
                }

                if ([] !== $clients) {
                    $builder->prependExtensionConfig('knpu_oauth2_client', [
                        'clients' => $clients,
                    ]);
                }
            }
        }

        if (!$builder->hasExtension('ux_icons')) {
            return;
        }

        $aliases = [
            'auth' => 'mdi:shield-account',
            'github' => 'mdi:github',
            'google' => 'mdi:google',
            'facebook' => 'mdi:facebook',
            'twitter' => 'mdi:twitter',
            'user' => 'mdi:account',
            'add_user' => 'mdi:account-plus',
            'login' => 'mdi:login',
            'logout' => 'mdi:logout',
            'profile' => 'mdi:account',
            'settings' => 'mdi:cog',
            'link' => 'mdi:link',
            'unlink' => 'mdi:link-off',
        ];

        if (class_exists(\Survos\TablerBundle\SurvosTablerBundle::class)) {
            $aliases = [
                'auth' => 'tabler:shield-lock',
                'github' => 'tabler:brand-github',
                'google' => 'tabler:brand-google',
                'facebook' => 'tabler:brand-facebook',
                'twitter' => 'tabler:brand-twitter',
                'user' => 'tabler:user',
                'add_user' => 'tabler:user-plus',
                'login' => 'tabler:login',
                'logout' => 'tabler:logout',
                'profile' => 'tabler:user',
                'settings' => 'tabler:settings',
                'link' => 'tabler:link',
                'unlink' => 'tabler:unlink',
            ];
        }

        $builder->prependExtensionConfig('ux_icons', [
            'aliases' => $aliases,
        ]);
    }
}
