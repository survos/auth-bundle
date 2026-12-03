<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Tests;

use Doctrine\DBAL\DriverManager;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\ORMSetup;
use Doctrine\ORM\Tools\SchemaTool;
use PHPUnit\Framework\TestCase;
use Survos\AuthBundle\Security\OidcUserProvider;
use Survos\AuthBundle\Security\ResourcePrincipal;
use Survos\AuthBundle\Service\OAuthUserResolver;
use Survos\AuthBundle\Service\OidcUserResolver;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;

require_once __DIR__.'/OAuthUserResolverTest.php';

final class OidcUserProviderTest extends TestCase
{
    private EntityManager $em;
    private OidcUserProvider $provider;

    protected function setUp(): void
    {
        $config = ORMSetup::createAttributeMetadataConfiguration([__DIR__], true);
        $config->enableNativeLazyObjects(true);
        $this->em = new EntityManager(DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]), $config);
        (new SchemaTool($this->em))->createSchema([$this->em->getClassMetadata(ResolverUser::class)]);
        $resolver = new OidcUserResolver(new OAuthUserResolver($this->em, ResolverUser::class), $this->em, ResolverUser::class);
        $this->provider = new OidcUserProvider($resolver, $this->em, ResolverUser::class, 'keycloak');
    }

    private function existing(string $email): ResolverUser
    {
        $user = new ResolverUser();
        $user->email = $email;
        $this->em->persist($user);
        $this->em->flush();

        return $user;
    }

    public function testOidcLoginCreatesAUserKeyedBySubject(): void
    {
        $user = $this->provider->loadUserByIdentifier('kc-sub-1', ['sub' => 'kc-sub-1', 'email' => 'alice@example.org', 'email_verified' => true]);

        self::assertInstanceOf(ResolverUser::class, $user);
        self::assertSame(['keycloak' => ['id' => 'kc-sub-1']], $user->identifiers);

        $this->em->clear();
        $again = $this->provider->loadUserByIdentifier('kc-sub-1', ['sub' => 'kc-sub-1', 'email' => 'renamed@example.org']);
        self::assertSame($user->id, $again->id);
    }

    public function testVerifiedEmailLinksAnAccountThatPredatesSso(): void
    {
        $existing = $this->existing('carol@example.org');

        $user = $this->provider->loadUserByIdentifier('kc-sub-2', ['sub' => 'kc-sub-2', 'email' => 'Carol@Example.org', 'email_verified' => true]);

        self::assertSame($existing->id, $user->id);
        self::assertSame(['keycloak' => ['id' => 'kc-sub-2']], $user->identifiers);
    }

    public function testUnverifiedOrMissingEmailVerificationNeverLinks(): void
    {
        $this->existing('carol@example.org');

        foreach ([false, 'true', null] as $verified) {
            try {
                $this->provider->loadUserByIdentifier('kc-sub-3', ['sub' => 'kc-sub-3', 'email' => 'carol@example.org', 'email_verified' => $verified]);
                self::fail('An unverified email must not hand over an existing account.');
            } catch (CustomUserMessageAuthenticationException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testWithoutClaimsItLoadsByIdentifierProperty(): void
    {
        $existing = $this->existing('dave@example.org');

        self::assertSame($existing->id, $this->provider->loadUserByIdentifier('dave@example.org')->id);
        self::assertSame($existing->id, $this->provider->refreshUser($existing)->id);

        $this->expectException(UserNotFoundException::class);
        $this->provider->loadUserByIdentifier('nobody@example.org');
    }

    public function testOnlyTheConfiguredUserClassIsSupported(): void
    {
        self::assertTrue($this->provider->supportsClass(ResolverUser::class));
        self::assertFalse($this->provider->supportsClass(ResourcePrincipal::class));

        $this->expectException(UnsupportedUserException::class);
        $this->provider->refreshUser(new ResourcePrincipal('https://issuer.example/', 'sub'));
    }
}
