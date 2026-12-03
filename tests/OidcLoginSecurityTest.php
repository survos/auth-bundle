<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Tests;

use PHPUnit\Framework\TestCase;
use Survos\AuthBundle\Security\OidcUserProvider;
use Survos\AuthBundle\SurvosAuthBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\InMemoryUserProvider;

/** survos_auth.oidc adds Symfony's native oidc_login to an application firewall. */
final class OidcLoginSecurityTest extends TestCase
{
    public const ISSUER = 'http://localhost:8180/realms/showcase';

    /** A security.yaml like the consuming sites': dev first, then main with form_login and a custom authenticator. */
    public static function appSecurity(): array
    {
        return [
            'providers' => ['app_users' => ['memory' => ['users' => []]]],
            'firewalls' => [
                'dev' => ['pattern' => '^/(_profiler|_wdt)/', 'security' => false],
                'main' => [
                    'lazy' => true,
                    'provider' => 'app_users',
                    'entry_point' => 'form_login',
                    'form_login' => ['login_path' => '/login', 'check_path' => '/login'],
                    'logout' => ['path' => '/logout'],
                ],
            ],
        ];
    }

    public static function oidc(array $overrides = []): array
    {
        return ['oidc' => array_replace(['issuer' => self::ISSUER, 'client_id' => 'showcase-app', 'client_secret' => 'secret'], $overrides)];
    }

    /** @return list<array> the security configs after the bundle's prepend, prepended one first */
    public static function project(array $config, ?array $appSecurity = null, string $environment = 'prod'): array
    {
        $builder = new ContainerBuilder();
        $builder->setParameter('kernel.environment', $environment);
        $builder->registerExtension(new SecurityExtension());
        $extension = (new SurvosAuthBundle())->getContainerExtension();
        $builder->registerExtension($extension);
        $builder->loadFromExtension('security', $appSecurity ?? self::appSecurity());
        $builder->loadFromExtension('survos_auth', $config);
        $extension->prepend($builder);

        return $builder->getExtensionConfig('security');
    }

    public function testWithoutAnIssuerSecurityIsUntouched(): void
    {
        self::assertCount(1, self::project([]));
        self::assertCount(1, self::project(['oidc' => ['provider_key' => 'authentik']]));
    }

    public function testOidcLoginIsAddedToTheFirewallWithTheStockProvider(): void
    {
        $configs = self::project(self::oidc());
        self::assertCount(2, $configs);
        $prepended = $configs[0];

        self::assertSame(['survos_oidc' => ['id' => OidcUserProvider::class]], $prepended['providers']);
        self::assertSame(['dev', 'main'], array_keys($prepended['firewalls']), 'the application\'s firewall order is kept');
        self::assertSame([], $prepended['firewalls']['dev']);
        self::assertSame([
            'provider_uri' => self::ISSUER,
            'client_id' => 'showcase-app',
            'client_authentication' => ['client_secret_basic' => 'secret'],
            'scope' => ['openid', 'email', 'profile'],
            'provider' => 'survos_oidc',
        ], $prepended['firewalls']['main']['oidc_login']);
    }

    public function testFlagsScopesAndPublicClient(): void
    {
        $login = self::project(self::oidc([
            'client_secret' => null,
            'scopes' => ['openid', 'email'],
            'refresh_access_token' => true,
            'enable_end_session' => true,
            'backchannel_logout' => true,
        ]))[0]['firewalls']['main']['oidc_login'];

        self::assertSame(['none' => true], $login['client_authentication']);
        self::assertSame(['openid', 'email'], $login['scope']);
        self::assertTrue($login['refresh_access_token']);
        self::assertTrue($login['enable_end_session']);
        self::assertTrue($login['backchannel_logout']);
    }

    public function testAnotherFirewallCanBeNamed(): void
    {
        $app = self::appSecurity();
        $app['firewalls']['admin'] = ['pattern' => '^/admin', 'form_login' => []];
        $firewalls = self::project(self::oidc(['firewall' => 'admin']), $app)[0]['firewalls'];

        self::assertSame(['dev', 'main', 'admin'], array_keys($firewalls));
        self::assertSame([], $firewalls['main']);
        self::assertArrayHasKey('oidc_login', $firewalls['admin']);
    }

    public function testUnknownFirewallFails(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('"api"');
        self::project(self::oidc(['firewall' => 'api']));
    }

    public function testClientIdIsRequired(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        self::project(self::oidc(['client_id' => null]));
    }

    public function testResourceFirewallsStayAheadOfTheApplicationFirewalls(): void
    {
        $config = ResourceSecurityTest::configuration() + self::oidc();
        $prepended = self::project($config)[0];

        self::assertSame(['corpus', 'dev', 'main'], array_keys($prepended['firewalls']));
        self::assertSame(['survos_resource', 'survos_oidc'], array_keys($prepended['providers']));
    }

    public function testEnabledWithoutAClientUsesTheSharedDevClientInDevAndTest(): void
    {
        foreach (['dev', 'test'] as $environment) {
            $login = self::project(['oidc' => ['enabled' => true]], null, $environment)[0]['firewalls']['main']['oidc_login'];

            self::assertSame(SurvosAuthBundle::SURVOS_DEV_OIDC_ISSUER, $login['provider_uri'], $environment);
            self::assertSame('https://auth.survos.com/application/o/survos-dev/', $login['provider_uri']);
            self::assertSame('survos-dev', $login['client_id']);
            self::assertSame(['none' => true], $login['client_authentication'], 'public client: PKCE, no secret');
        }
    }

    public function testProductionNeverFallsBackToTheDevClient(): void
    {
        foreach (['prod', 'staging'] as $environment) {
            $login = self::project(['oidc' => ['enabled' => true]], null, $environment)[0]['firewalls']['main']['oidc_login'];

            self::assertSame('%env(OIDC_ISSUER)%', $login['provider_uri'], $environment);
            self::assertSame('%env(OIDC_CLIENT_ID)%', $login['client_id']);
            self::assertSame(['client_secret_basic' => '%env(OIDC_CLIENT_SECRET)%'], $login['client_authentication']);
        }
    }

    public function testAnExplicitClientWinsInEveryEnvironment(): void
    {
        foreach (['dev', 'prod'] as $environment) {
            $login = self::project(self::oidc(), null, $environment)[0]['firewalls']['main']['oidc_login'];

            self::assertSame(self::ISSUER, $login['provider_uri'], $environment);
            self::assertSame('showcase-app', $login['client_id']);
            self::assertSame(['client_secret_basic' => 'secret'], $login['client_authentication']);
        }
    }

    public function testIssuerWithoutClientIdFails(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        self::project(['oidc' => ['enabled' => true, 'issuer' => self::ISSUER]], null, 'dev');
    }

    public function testSymfonyCompilesTheMergedFirewall(): void
    {
        // test: the survos-dev public client; prod: the OIDC_* environment variables, unresolved at compile time
        foreach (['test', 'prod'] as $environment) {
            $kernel = new OidcLoginKernel($environment, true);
            $kernel->boot();
            try {
                self::assertSame(['dev', 'main'], $kernel->getContainer()->getParameter('security.firewalls'), 'dev still matches before main');
            } finally {
                $kernel->shutdown();
            }
        }
    }
}

final class OidcLoginKernel extends Kernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
    }

    public function getCacheDir(): string
    {
        return ($_SERVER['AUTH_TEST_CACHE'] ?? sys_get_temp_dir().'/survos-resource-tests').'/oidc-login-'.$this->environment.'-'.getmypid();
    }

    public function getLogDir(): string
    {
        return $this->getCacheDir();
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', ['secret' => 'test-only', 'router' => ['utf8' => true], 'http_client' => true, 'session' => true]);
        $configs = OidcLoginSecurityTest::project(['oidc' => ['enabled' => true, 'refresh_access_token' => true, 'enable_end_session' => true]], null, $this->environment);
        foreach ($configs as $security) {
            $container->extension('security', $security);
        }
        // stands in for the bundle's Doctrine-backed OidcUserProvider
        $container->services()->set(OidcUserProvider::class, InMemoryUserProvider::class);
        $container->services()->set('logger', \Psr\Log\NullLogger::class);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->import('security.route_loader', 'service');
    }
}
