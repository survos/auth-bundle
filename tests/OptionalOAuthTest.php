<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Tests;

use PHPUnit\Framework\TestCase;
use Survos\AuthBundle\Security\Authenticator;
use Survos\AuthBundle\Service\AuthService;
use Survos\AuthBundle\SurvosAuthBundle;
use Symfony\Component\DependencyInjection\ContainerBuilder;

final class OptionalOAuthTest extends TestCase
{
    public function testSocialLoginRequiresTheBundleOnlyWhenConfigured(): void
    {
        $builder = new ContainerBuilder();
        $builder->setParameter('kernel.bundles', []);
        $builder->setParameter('kernel.environment', 'test');
        $builder->setParameter('kernel.debug', false);
        $extension = (new SurvosAuthBundle())->getContainerExtension();
        $builder->registerExtension($extension);
        $extension->load([], $builder);

        self::assertFalse($builder->hasDefinition(Authenticator::class));
        self::assertNull($builder->getDefinition('survos_auth.base_service')->getArgument('$clientRegistry'));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('composer require knpuniversity/oauth2-client-bundle');
        $extension->load([['providers' => ['github' => ['client_id' => 'test']]]], $builder);
    }

    public function testOAuthIsDetectedBeforeSymfonyIsolatesTheExtension(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.bundles', []);
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.debug', false);
        $container->registerExtension(new class extends \Symfony\Component\DependencyInjection\Extension\Extension {
            public function getAlias(): string
            {
                return 'knpu_oauth2_client';
            }

            public function load(array $configs, ContainerBuilder $container): void
            {
            }
        });
        $extension = (new SurvosAuthBundle())->getContainerExtension();
        $container->registerExtension($extension);
        $container->loadFromExtension('survos_auth', ['providers' => ['github' => ['client_id' => 'test']]]);
        (new \Symfony\Component\DependencyInjection\Compiler\MergeExtensionConfigurationPass())->process($container);

        self::assertTrue($container->hasDefinition(Authenticator::class));
        self::assertSame('knpu.oauth2.registry', (string) $container->getDefinition('survos_auth.base_service')->getArgument('$clientRegistry'));
    }

    public function testLoginWorksWithoutSocialClientsUntilOneIsRequested(): void
    {
        $auth = new AuthService('App\Entity\User', ['allow_login' => 'all']);
        self::assertTrue($auth->allowLogin());
        self::assertSame([], $auth->getOauthClientKeys());
        self::assertSame([], $auth->getOauthClients());

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('composer require knpuniversity/oauth2-client-bundle');
        $auth->getProviderUser('github', 'unused');
    }
}
