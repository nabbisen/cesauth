# Security model

What cesauth protects against, what it relies on, and what it leaves to you.
To report a vulnerability, follow the
[security policy](https://github.com/nabbisen/cesauth/blob/main/.github/SECURITY.md).

Before you deploy, use the
[pre-flight checklist](../deployment/preflight.md), and read
[Known limitations](../known-limitations.md).

## What cesauth defends against

| Threat | Defence |
|---|---|
| Listening on the network | HTTPS only; HSTS |
| Stealing a password | There are none |
| Phishing | A passkey works only on the real hostname. A magic-link code can still be phished. |
| Guessing a magic-link code | One use, 10 minutes, five attempts |
| Guessing an authenticator code | Five attempts per sign-in |
| Stealing an authorization code | PKCE with S256, exact `redirect_uri`, one use |
| Stealing a refresh token | [Rotation; reuse revokes the whole family](./oidc-tokens.md#refresh-rotation) |
| Forging a session | HMAC-signed `__Host-` cookie, and server-side state |
| CSRF | [One defence per route](./csrf.md) |
| Script injection | Content Security Policy with nonces |
| Finding out who has an account | [Uniform answers](./generic-error-policy.md) |
| Changing the audit log unnoticed | [Hash chain, checked daily](./audit-log-hash-chain.md) |

## What it does not defend against

- **Someone with access to your Cloudflare account.** They can replace the
  Worker, read the database and change the audit log together with its
  checkpoint. Protect the account with multi-factor authentication and give
  API tokens narrow scopes.
- **Someone who controls the user's mailbox.** They can sign in by magic
  link. Passkeys or an authenticator app reduce the risk.
- **Malware on the user's device.** cesauth cannot tell it from the user.
- **Floods of requests.** Only [five operations](./turnstile.md) are rate
  limited. Use Cloudflare's own protection for the rest.

## Secrets

| Secret | If it leaks |
|---|---|
| `JWT_SIGNING_KEY` | Anyone can issue tokens for any user |
| `SESSION_COOKIE_KEY` | Sessions still need a valid server-side entry, but the signature no longer protects them. The same holds for the short message after an action, whose key is derived from this one. |
| `ADMIN_API_KEY` | Full control of the admin API |
| `TOTP_ENCRYPTION_KEY` | Together with a copy of the database, all authenticator codes |

No key is derived from a secret in another row, so losing one does not
expose the others.
[Secrets](../deployment/secrets.md) explains how to create and replace them,
and [Disaster recovery](../deployment/disaster-recovery.md) what to do after
a leak.

`ADMIN_API_KEY` is optional. Without it, tokens in the `admin_tokens` table
still work; there is no insecure default.

## Two guarantees worth knowing

1. **A code works once.** If two requests redeem the same authorization
   code at the same time, exactly one gets tokens.
2. **A stolen refresh token stops itself.** As soon as both the thief and
   the real client have used it, the whole family is revoked.

Both need strict ordering, which is why this state lives in
[Durable Objects](./storage.md) and not in the database.

## Two authorization systems

| Surface | Decided by |
|---|---|
| `/admin/console`, `/admin/tenancy`, `/api/v1` | The admin token's [role](./admin-console.md#roles) |
| `/admin/t/<tenant>` | [Role assignments and permissions](./tenancy.md#authorization) |

They are separate. Giving a user the role `system_admin` does not let them
into the console.

## Logs

Codes, tokens and keys are never written to logs or to the audit log.
Categories that can carry personal data are off by default. See
[Logging](./logging.md).

## Dependencies

`.github/workflows/audit.yml` checks all dependencies against the RustSec
advisory database on every push to `main`, on every pull request, and every
Monday. A finding fails the workflow; on a push it also opens an issue.

A green result does **not** mean that there are no known advisories. It
means that there are none beyond those accepted in `.cargo/audit.toml`,
which gives the reason for each and what would change the decision.

When there is a new finding:

1. Read the advisory, and check whether cesauth uses the affected code.
2. Prefer updating: `cargo update -p <crate>`.
3. If that is impossible or the advisory does not apply, add it to
   `.cargo/audit.toml` with the reason and a condition for looking again.
4. Name the advisory in the changelog of the release that resolves it, and
   close the issue.

## Reviews

[Security reviews](./attack-surface-review-cadence.md) describes when the
code is reviewed and where the findings are.
