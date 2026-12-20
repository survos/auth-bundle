# Survos Auth Bundle

Symfony bundle for OAuth login and provider-driven onboarding UX.

```bash
composer req survos/auth-bundle
```

Native Symfony OIDC uses Symfony HttpClient and requires `web-token/jwt-library` for token verification.
For social OAuth login or account linking, install `composer require knpuniversity/oauth2-client-bundle`
and the provider's client. Enable KnpUOAuth2ClientBundle if Flex did not register it.

## Configuration Model

Use `survos_auth` as the canonical config. The bundle prepends `knpu_oauth2_client` client config automatically.

### 1) Configure providers

`config/packages/survos_auth.yaml`:

```yaml
survos_auth:
    production_url_base: '%env(PRODUCTION_URL)%'
    providers:
        github:
            client_id: '%env(OAUTH_GITHUB_CLIENT_ID)%'
            client_secret: '%env(OAUTH_GITHUB_CLIENT_SECRET)%'
            scopes: ['user:email', 'read:user']
        google:
            client_id: '%env(OAUTH_GOOGLE_CLIENT_ID)%'
            client_secret: '%env(OAUTH_GOOGLE_CLIENT_SECRET)%'
            scopes: ['email', 'profile', 'openid']
```

Optional per-provider keys supported:

- `type`
- `redirect_route`
- `redirect_params`
- `use_state`

Global optional key:

- `production_url_base` (used by provider setup pages to render production callback URLs)

`scopes` are used by your app at redirect time and are not forwarded into KnpU config.

### 2) Add env vars

```bash
OAUTH_GITHUB_CLIENT_ID=
OAUTH_GITHUB_CLIENT_SECRET=
OAUTH_GOOGLE_CLIENT_ID=
OAUTH_GOOGLE_CLIENT_SECRET=
```

### 3) Keep knpu config minimal

`config/packages/knpu_oauth2_client.yaml`:

```yaml
knpu_oauth2_client:
    clients: { }
```

## User Entity

Implement `OAuthIdentifiersInterface` and use `OAuthIdentifiersTrait`.

All providers share one nullable `identifiers` JSONB column. Do not add provider-specific
ID properties or traits such as `GoogleIdTrait`. Adding a provider needs configuration,
not another database migration. Password hashes remain separate; OAuth-only users need
a nullable password column.

The public `identifiers` property uses a PHP property hook to normalize legacy string
IDs into records. `setIdentifier('google', '123')` stores `['google' => ['id' => '123']]`;
setting another provider preserves the existing entries. Existing array records remain
readable, and the method accessors remain available for existing callers. New login
records contain the provider ID, not access tokens or a complete provider profile.
Exclude this field from session serialization if legacy records contain tokens.

```php
use Survos\AuthBundle\Traits\OAuthIdentifiersInterface;
use Survos\AuthBundle\Traits\OAuthIdentifiersTrait;

class User implements OAuthIdentifiersInterface
{
    use OAuthIdentifiersTrait;
}
```

## Useful Routes

- `/oauth/connect/{provider}`
- `/oauth/check/{provider}`
- `/oauth/providers`
- `/oauth/provider/{providerKey}`

## UI

Twig components are available and should be rendered with `twig:` tags.

```twig
<twig:OAuth />
<twig:auth_login />
<twig:auth_register />
<twig:auth_profile />
```

## Local accounts and sign-in methods

Social login creates an app-owned user with a nullable password. Returning users are
looked up by provider key and stable subject in `identifiers`, including legacy scalar
and `token` records. Email alone never links accounts. PostgreSQL and SQLite are supported;
other platforms need a corresponding JSON lookup implementation.

A matching email prompts the reader to sign in using their existing method and then
connect the provider from Account settings. `/auth/account` (`auth_profile`) offers
CSRF-protected provider linking and optional password creation. Linking requires an
existing authenticated session and a fresh provider authorization with matching state;
identities already owned by another user cannot be attached. Existing passwords must
be supplied before replacement. Passwords use Symfony's configured hasher.

The local user's ID stays unchanged, so bookmarks, folders, and other app-owned data
remain attached regardless of sign-in method. Museum membership, onboarding and role
approval remain the host application's responsibility. Configure `login_route` (default
`app_login`) and `new_user_redirect_route` for the host app. The callback must be handled
by `Survos\AuthBundle\Security\Authenticator` on the firewall.

## Single sign-on with Symfony's `oidc_login` (Authentik at auth.survos.com)

Browser login goes through Symfony 8.2's native `oidc_login` against our Authentik at
auth.survos.com (Keycloak works too, but isn't deployed). Provider, the shared dev client and how
production clients are registered: [doc/identity-providers.md](doc/identity-providers.md).
`oidc_login` needs `web-token/jwt-library`, which the bundle only suggests:
`composer require web-token/jwt-library` (the container fails with that hint when `oidc` or
`resources` is configured without it).

Turn it on and the bundle adds `oidc_login` to an existing firewall of your `security.yaml`,
keeping its other authenticators (`form_login`, `DevAutoLoginAuthenticator`) and the order of
your firewalls:

```yaml
# config/packages/survos_auth.yaml
survos_auth:
    oidc:
        enabled: true
        # issuer, client_id, client_secret: leave unset. dev/test use the shared public client
        #   survos-dev (https://auth.survos.com/application/o/survos-dev/, PKCE, no secret);
        #   every other environment reads OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET.
        #   Set them here only to use another client in every environment.
        # scopes: [openid, email, profile]
        # provider_key: authentik   # key of the subject in User::$identifiers
        # firewall: main
        # refresh_access_token: true
        # enable_end_session: true  # log out of the provider too
        # backchannel_logout: true  # the provider ends the session here when it ends there
```

```dotenv
# production environment of the app (its own Authentik client, see doc/identity-providers.md)
OIDC_ISSUER=https://auth.survos.com/application/o/<slug>/
OIDC_CLIENT_ID=<app>
OIDC_CLIENT_SECRET=...
```

Production never falls back to the dev client. Without `enabled` (or an `issuer`) nothing
changes, so sites that do not opt in are unaffected. With several authenticators on the
firewall, set its `entry_point` (e.g. `form_login`). Routes for the callback (`/oidc/callback`)
and back-channel logout come from the `security.route_loader` import.

The firewall's `oidc_login` uses `Survos\AuthBundle\Security\OidcUserProvider`, which hands the
claims to `OidcUserResolver`: users are found by the subject stored in `identifiers` under
`provider_key`, created on first login, and an account that predates SSO is linked by email the
first time only when the provider says `email_verified: true`. Outside `oidc_login` it looks
users up by `identifier_property` (default `email`). Put account status checks (inactive,
banned) in a user checker. Apps configuring `oidc_login` by hand (zm, zm-deps) can use the same
provider instead of writing their own:

```yaml
security:
    providers:
        app_users: { id: Survos\AuthBundle\Security\OidcUserProvider }
```

Things to know:

- The subject differs per provider and per Keycloak realm. Users moving between them re-link by
  verified email; a stale `identifiers` entry for the same `provider_key` blocks that until it
  is removed.
- Only trust `email_verified` from a provider you run.
- For Google, GitHub and other social logins, prefer configuring them in the identity provider
  (one login then covers every site, and the app only knows the provider) over `providers` here
  via knpu/oauth2-client. The knpu-based `providers` keep working for sites that use them.

### APIs: Keycloak access tokens

Keycloak types its access tokens `JWT`, not `at+jwt` (RFC 9068), so turn that check off for a
Keycloak authority used by `resources`:

```yaml
survos_auth:
    authorities:
        keycloak:
            issuer: 'https://<keycloak-host>/realms/<realm>'
            enforce_at_jwt_type: false   # default true
```

Bundle regression tests from the monorepo:

```bash
vendor/bin/phpunit --no-configuration --bootstrap bu/auth-bundle/tests/bootstrap.php bu/auth-bundle/tests
```

## Setup skill

Use [oauth-login](skills/oauth-login/SKILL.md) when wiring another application:
provider callbacks, app-owned accounts, optional passwords, linking, credentials,
schema rollout, and verification. It includes Ink's working configuration as a
reference without embedding credentials.
