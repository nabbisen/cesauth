# Known limitations

This page lists where the current release does not do what you would
reasonably expect, and what you can do about it. Read it before you plan
an integration or a production date.

Last checked against **0.111.0**. "Tested" means observed on a locally
running Worker. "Read" means found in the source code but not exercised.

## Signing in

| What happens | Basis | What you can do |
|---|---|---|
| **The email form on the sign-in page is rejected** with `invalid_request`. The page sends no CSRF token, and the server requires one. | Tested | Call the magic-link endpoints with JSON, as in [the curl walkthrough](./beginner/first-oidc-flow.md), from a page of your own on the same address. |
| **There is no page for adding a passkey.** The routes `/webauthn/register/…` work, but nothing in the browser calls them. New users therefore cannot use passkeys. | Read | Build that page yourself, on the same hostname. |
| **The first sign-in through an application fails** at `/token` with `invalid_grant`. The code returned after a fresh sign-in is encoded once too often. | Tested with a magic link. Passkeys share the code. | It works when the user already has a cesauth session. Send the user to `/authorize` again after the failure, and the second attempt succeeds. |
| **`/userinfo` does not work.** It answers `401` for every token when the signing key is registered as documented. | Tested | Request the `profile` and `email` scopes and read the claims from the ID token. |
| **`/introspect` reports every access token as inactive.** Refresh tokens are reported correctly. | Tested | Verify access tokens yourself against `/jwks.json`. |
| A user who is sent to sign in from a `/me/…` page does not return to that page. | Read | Open the page again. |
| The Turnstile challenge is never shown, but is demanded after repeated magic-link requests. Those requests then fail until the limit resets, whether or not you configured Turnstile. | Read | Wait about five minutes. |

Changing the encoding of the registered signing key does not help with
`/userinfo` or `/introspect`: the endpoints then fail with `500` instead,
and `/jwks.json` becomes invalid for your clients.

## Tokens and sessions

| What happens | Basis | What you can do |
|---|---|---|
| **A client's `allowed_scopes` are not enforced.** `/authorize` and `/token` grant whatever scope the client asks for. | Tested | Do not treat a scope in a token as proof that you allowed it to that client. Check the client id as well. |
| **Retired signing keys stay trusted.** `retired_at` is ignored, and the key stays in `/jwks.json`. | Tested | [Delete the key's row](./deployment/secrets.md#jwt-signing-key). |
| After a silent sign-in, `auth_time` is the current time, not the time the user really signed in. | Read | Send `max_age` or `prompt=login` when you need a fresh sign-in. Do not rely on `auth_time`. |
| The idle timeout is applied on `/me/…` pages, not at `/authorize`. An idle session can still sign the user in to an application until its absolute lifetime ends. | Read | Lower `SESSION_TTL_SECS`, or send `max_age`. |
| Tokens carry no tenant claim. | Tested | Keep your own mapping from user or client to tenant. |

## Tenants and users

| What happens | Basis | What you can do |
|---|---|---|
| **Suspending or deleting a tenant does not stop its users signing in.** | Tested for suspension | Also revoke their sessions, and block them in your applications. |
| A user's status is not checked at `/authorize`, and there is no screen or API to disable a user. | Read | Delete the user, or revoke their sessions. |
| **An admin token for a tenant administrator is not limited to that tenant.** On the operator routes it has the rights of its admin role. | Tested | Give such tokens only to people you trust with the whole deployment, always with the role `read_only`. |
| Subscription changes need an existing subscription, but nothing creates one. | Read | Insert the row with SQL. |
| Accepting an invitation makes the user a member of the tenant, but gives no permissions in it. | Read | [Assign a role](./expert/admin-operations.md#give-a-role) as well. |
| The role on an invitation is not checked when it is issued. With a misspelt role the user gets an account, but no membership. | Read | Use exactly `owner`, `admin` or `member`. |

## Operations

| What happens | Basis | What you can do |
|---|---|---|
| **Migration 0020 fails or corrupts passkeys** on a database that already has some. New installations are not affected. | Tested in SQLite | [Change one statement first](./deployment/migration-procedures.md#migration-0020-fails-if-you-have-passkeys). |
| **`cesauth-migrate import` and `refresh-staging` do not work.** | Read | [Use a D1 export](./deployment/data-migration.md#moving-a-deployment). |
| Redacted exports still contain email addresses in the audit log. | Read | Treat them as personal data. |
| **After audit retention deletes its first rows, "Verify now" reports tampering that did not happen.** The daily check does not have this problem. | Tested | Do not use "Verify now" once rows have been deleted, or set `AUDIT_RETENTION_DAYS = "0"`. By default nothing is deleted before 365 days. If the false alarm is already there, see [When the check fails](./expert/audit-log-hash-chain.md#when-the-check-fails). |
| The shorter retention for introspection events has no effect. They are kept as long as the rest. | Read | Expect more rows if you use `/introspect` heavily. |
| Abandoned authenticator-app enrolments are cleaned up only on some days. | Read | [Delete them by hand](./deployment/totp.md#unfinished-enrolments). |
| The TOTP key cannot be rotated without everyone enrolling again. | Read | [Plan for it](./deployment/totp.md#replacing-the-encryption-key). |

If you find something that belongs here, please open an issue. If it could
be used to attack a deployment, follow the
[security policy](https://github.com/nabbisen/cesauth/blob/main/.github/SECURITY.md)
instead.
