# Glossary

**Adapter.** Code that implements a *port* for a certain storage or service.
See [Ports and adapters](../expert/ports-adapters.md).

**Admin token.** The credential of an operator. Has one of four roles. See
[Admin console](../expert/admin-console.md#roles).

**Audit log.** The record of what happened, in the D1 table `audit_events`.
Each row is chained to the one before, so later changes can be noticed. Not
the same as the *logs*.

**Authorization code.** A short-lived value that an application exchanges for
tokens.

**Binding.** The name under which the Worker finds a service, such as `DB`,
declared in `wrangler.toml`.

**Challenge.** A step in progress that can be completed once: an
authorization code, a mailed code, a passkey request, a pending sign-in. Kept
in the Durable Object `AuthChallenge` until it is used or expires.

**Client.** An application registered with cesauth. *Confidential* clients
have a secret, *public* clients do not.

**Core.** The crate `cesauth-core` with all rules, independent of Cloudflare.

**CSRF.** An attack in which another website makes the browser send a
request in the user's name. See [CSRF protection](../expert/csrf.md).

**D1.** Cloudflare's SQL database.

**Durable Object (DO).** Cloudflare storage in which each object handles one
request at a time. Used where something must happen only once.

**Family.** All refresh tokens that come from one sign-in. If an old one is
used again, the whole family ends.

**Handle.** The random id of a *challenge*.

**Home tenant.** The one tenant a user belongs to. The user can be a *member*
of others.

**Introspection.** Asking cesauth whether a token is valid (RFC 7662).

**`jti`.** The unique id in an access token. cesauth does not keep a list of
revoked ones, because access tokens live only for minutes.

**JWKS.** The list of public keys at `/jwks.json`.

**`kid`.** The id of a signing key. The token's header names it, and the JWKS
lists it. Keys stay listed until their row is **deleted**; see
[Secrets](../deployment/secrets.md#jwt-signing-key).

**KV.** Cloudflare's key-value store. Values can be slightly old, so nothing
that decides about security is read from it.

**Logs.** Technical messages, one JSON object per line. See
[Logging](../expert/logging.md).

**Magic link.** Signing in with a code sent by mail. Despite the name, the
user types a code.

**Passkey.** A key pair on the user's device that replaces a password, using
the *WebAuthn* standard.

**Pending authorization.** The application's request that is kept while the
user signs in.

**PKCE.** A secret that binds an authorization code to the application that
asked for it (RFC 7636). cesauth always requires it, with `S256`.

**Port.** A trait in `core` that says what the rules need from storage.

**Recovery code.** A one-time code for a user who lost their authenticator
app.

**Relying party (RP).** In WebAuthn, the site a passkey belongs to: the
cesauth deployment, set with `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME` and
`WEBAUTHN_RP_ORIGIN`. In OIDC, the word means the application.

**Scope.** What an application asks for, such as `email`. In
[Tenancy](../expert/tenancy.md#scopes), the place where a role applies.

**Tenant.** One customer or organisation within a deployment. See
[Tenancy](../expert/tenancy.md).

**TOTP.** The six-digit code of an authenticator app. In cesauth a second
step after a magic link, never a sign-in by itself.

**Turnstile.** Cloudflare's alternative to a CAPTCHA. See
[Rate limits and Turnstile](../expert/turnstile.md).

**Wrangler.** Cloudflare's command-line tool. The version is fixed in
`package.json`.
