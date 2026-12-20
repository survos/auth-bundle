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
