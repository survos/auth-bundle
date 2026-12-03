<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Tests;

use PHPUnit\Framework\TestCase;
use Survos\AuthBundle\Command\UserCreateCommand;

final class UserCreateCommandTest extends TestCase
{
    public function testHashesAreRecognizedAndPlainPasswordsAreNot(): void
    {
        self::assertTrue(UserCreateCommand::isPasswordHash(password_hash('tt', PASSWORD_BCRYPT, ['cost' => 4])));
        if (\defined('PASSWORD_ARGON2ID')) {
            self::assertTrue(UserCreateCommand::isPasswordHash(password_hash('tt', PASSWORD_ARGON2ID)));
        }
        foreach (['tt', 'correct horse battery staple', '$2y$', '$argon2id$'] as $plain) {
            self::assertFalse(UserCreateCommand::isPasswordHash($plain), $plain);
        }
    }
}
