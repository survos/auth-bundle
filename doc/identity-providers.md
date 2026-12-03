# Identity providers for Survos sites

How our sites sign users in through OpenID Connect. The Symfony side is in the
[README](../README.md) (`survos_auth.oidc`, `OidcUserProvider`); APIs are in
[resource-authentication.md](resource-authentication.md).

## The provider: Authentik at auth.survos.com

Our identity provider is Authentik at `https://auth.survos.com`, the Dokku app `authentik` on fsn1
(repository `survos-sites/authentik`, locally `~/sites/authentik`; `web` and `worker` processes).
Sites sign in through Symfony 8.2's `oidc_login`. Each Authentik application has its own issuer,
`https://auth.survos.com/application/o/<slug>/`.

Keycloak stays supported by the bundle (see [Keycloak](#keycloak-supported-not-deployed)) but is not
deployed.

## Turning login on in an app

```yaml
# config/packages/survos_auth.yaml
survos_auth:
    oidc:
        enabled: true
```

and an `oidc_login`-capable firewall (`main` by default; `survos_auth.oidc.firewall` names another),
plus `composer require web-token/jwt-library`. The bundle adds `oidc_login` to that firewall with
`OidcUserProvider`. Which client it uses depends on the environment:

| environment | issuer | client | secret |
|---|---|---|---|
| `dev`, `test` | `https://auth.survos.com/application/o/survos-dev/` | `survos-dev` | none (public client, PKCE) |
| anything else (`prod`, staging) | `%env(OIDC_ISSUER)%` | `%env(OIDC_CLIENT_ID)%` | `%env(OIDC_CLIENT_SECRET)%` |

Production never falls back to the dev client: outside `dev` and `test`, a missing `OIDC_*` variable
is an error, not a silent switch. Setting `issuer` and `client_id` (and `client_secret`, or none for a
public client) in the bundle config overrides both rows, in every environment.

## Local development: the shared survos-dev client

Every app uses one Authentik client in development, `survos-dev`, so nothing has to be registered or
distributed per repository:

- issuer `https://auth.survos.com/application/o/survos-dev/`, client id `survos-dev`;
- a **public** client: no secret, the authorization code is bound by PKCE (S256). Symfony 8.2
  declares it with `client_authentication: { none: true }` and refuses to turn PKCE or the ID-token
  signature check off for it;
- redirect URIs: any `https://*.wip/oidc/callback` and `https://<machine>-<app>.survos.org/oidc/callback`
  (dev tunnels). `/oidc/callback` is `oidc_login`'s default `check_path`.

It is defined in `blueprints/survos-dev.yaml` in the authentik repository. Dev users sign in with
their auth.survos.com account; each app creates its local user on first login.

Older per-app dev clients (`zm-dev`, `kpa-dev`, confidential, secrets in each app's `.env.local`)
still work for apps that set them explicitly.

## Production clients: one blueprint per site

Each production site gets its own confidential client, declared in git in the authentik repository
(see its README, "Blueprints: clients live in git"):

1. Copy `blueprints/zm.yaml` to `blueprints/<app>.yaml` and rename the provider, application, slug
   and `client_id` (use the app name).
2. Set the production redirect URIs: `^https://<host>/oidc/callback$` (authorization) and the site's
   pages for logout.
3. Keep `grant_types: [authorization_code, refresh_token]`, the scope mappings (openid,
   `survos/oauth2/scope-email`, profile) and the `signing_key`. Without a signing key Authentik signs
   ID tokens HS256 with the client secret, which Symfony refuses.
4. The secret is `client_secret: !Env <APP>_OIDC_CLIENT_SECRET`: generate one, set it in Dokku config
   on `authentik` (`dokku config:set authentik <APP>_OIDC_CLIENT_SECRET=...`), never in git.
5. Push authentik; it applies blueprints on boot and on change.
6. In the app's production environment set
   `OIDC_ISSUER=https://auth.survos.com/application/o/<slug>/`, `OIDC_CLIENT_ID=<app>` and
   `OIDC_CLIENT_SECRET` (the same secret).

Changes made by hand in the Authentik admin to blueprint-managed objects are overwritten the next time
the blueprint is applied.

## Users across providers and clients

`OidcUserResolver` (behind `OidcUserProvider`) finds users by the `sub` claim, stored in the user's
`identifiers` under `survos_auth.oidc.provider_key` (default `authentik`). The `sub` differs per
provider (Authentik vs Keycloak) and per Keycloak realm. When it changes, an existing account is
re-linked by email, but only when the token says `email_verified: true`. So a provider must only
mark addresses verified that it has verified. Never trust `email_verified` from a provider we do not
run.

## Keycloak (supported, not deployed)

`survos_auth.oidc` works against Keycloak too (issuer `https://<host>/realms/<realm>`; set
`provider_key: keycloak`). For APIs, a Keycloak authority needs `enforce_at_jwt_type: false`, since
Keycloak types its access tokens `JWT` rather than `at+jwt`.

If it is ever deployed on fsn1: a database in the shared Postgres cluster (not a Dokku postgres
service), `KC_HOSTNAME` set to the public hostname, `KC_PROXY_HEADERS=xforwarded` behind nginx and
Cloudflare, a real SMTP provider, a locked-down admin console, about 1 GB of RAM.

Local reference: `~/tacman/symfony-showcase`, branch `tac` (github.com/tacman/symfony-showcase).
`KC_SMTP_HOST=host.docker.internal podman compose up -d --wait keycloak` starts it at
http://localhost:8180 (realm `showcase`, clients `showcase-app` and `showcase-cli`). The realm allows
self-registration with email verification and sends mail to Mailpit (realm `smtpServer` host
`${KC_SMTP_HOST:mailer}`, resolved when the realm is imported; SMTP 1025, UI on 18025 on Tac's Mac).
`src/Security/OidcSignUpListener.php` adds `prompt=create` through Symfony 8.2's
`OidcAuthorizationRequestEvent` when a link carries `?signup=1`, so "Sign up" opens the registration
form; the app never handles passwords and creates users on their first login.

## Authentik or Keycloak

Keycloak is built around end-user login and API scopes across many sites (realms, client scopes,
brokering Google and GitHub, self-registration). Authentik is stronger as forward-auth in front of
internal tools that have no login of their own. The Symfony side is the same for both: `oidc_login`
for browsers, the `access_token` OIDC handler for APIs, `OAUTH2_SCOPE()` in access control, apart
from Keycloak needing `enforce_at_jwt_type: false`.
