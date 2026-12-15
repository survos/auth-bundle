<?php

declare(strict_types=1);

namespace Survos\AuthBundle\Service;

use KnpU\OAuth2ClientBundle\Client\OAuth2ClientInterface;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use League\OAuth2\Client\Token\AccessTokenInterface;

/**
 * The email a provider vouches for: one it has verified as belonging to the person signing in.
 * Only such an email may link a new provider to an existing account; an unverified one would let
 * anyone who registers your address at a careless provider take over your account.
 *
 * Google sends email_verified. GitHub lists verified addresses at /user/emails, which needs the
 * user:email scope; without it, GitHub vouches for nothing. Other providers vouch for nothing
 * until a rule for them is added here.
 */
final class VerifiedEmail
{
    public function __construct(private bool $enabled = true)
    {
    }

    public function for(string $provider, OAuth2ClientInterface $client, AccessTokenInterface $token, ResourceOwnerInterface $identity): ?string
    {
        if (!$this->enabled) {
            return null;
        }
        $data = $identity->toArray();

        return match ($provider) {
            'google' => true === ($data['email_verified'] ?? null) && \is_string($data['email'] ?? null) ? $data['email'] : null,
            'github' => $this->github($client, $token, \is_string($data['email'] ?? null) ? $data['email'] : null),
            default => null,
        };
    }

    private function github(OAuth2ClientInterface $client, AccessTokenInterface $token, ?string $email): ?string
    {
        try {
            $provider = $client->getOAuth2Provider();
            $emails = $provider->getParsedResponse($provider->getAuthenticatedRequest('GET', 'https://api.github.com/user/emails', $token));
        } catch (\Throwable) {
            return null; // no user:email scope, or GitHub is down: vouch for nothing
        }
        if (!\is_array($emails)) {
            return null;
        }
        $verified = array_values(array_filter($emails, static fn ($e) => \is_array($e) && true === ($e['verified'] ?? null) && \is_string($e['email'] ?? null)));
        // The address the identity carries, if GitHub verified it; otherwise the verified primary.
        foreach ($verified as $e) {
            if (null !== $email && 0 === strcasecmp($e['email'], $email)) {
                return $e['email'];
            }
        }
        foreach ($verified as $e) {
            if (true === ($e['primary'] ?? null)) {
                return $e['email'];
            }
        }

        return null;
    }
}
