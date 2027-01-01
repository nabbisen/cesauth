# Known limitations

This page lists where the current release does not do what you would
reasonably expect, and what you can do about it. Read it before you plan
an integration or a production date.

Last checked against **0.112.0**. "Tested" means observed on a locally
running Worker. "Read" means found in the source code but not exercised.

## Admin pages

| What happens | Basis | What you can do |
|---|---|---|
| `/admin/tenancy` does not show the members of a group. | Read | List them with `GET /api/v1/groups/:gid/memberships`. |

## Signing in

| What happens | Basis | What you can do |
|---|---|---|
| **There is no page for adding a passkey.** The routes `/webauthn/register/…` work, but nothing in the browser calls them. New users therefore cannot use passkeys. | Read | Build that page yourself, on the same hostname. |
| **The sign-in page needs JavaScript.** Without it, `/` and `/login` show no form. | Read | There is no way around it today. Tell your users. |
| A user who is sent to sign in from a `/me/…` page does not return to that page. | Read | Open the page again. |
| **A passkey is accepted even if the device did not ask for a PIN or fingerprint**, and no authenticator code is asked for afterwards. | Read | Do not count a passkey sign-in as two factors. |
| The message after an action on a `/me/…` page is never shown, not even when ending other sessions failed. | Read | Check the list of sessions afterwards. |
| The Turnstile challenge is never shown, but is demanded after repeated magic-link requests. Those requests then fail until the limit resets, whether or not you configured Turnstile. | Read | Wait about five minutes. |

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
| A user's status is not checked at `/authorize`, and there is no screen or API to disable a user. | Read | Revoke their sessions and block them in your applications. |
| **Deleting an account does not end its sessions or refresh tokens.** | Read | [End the sessions first](./expert/admin-operations.md#account-deletion). Refresh tokens can work until they expire. |
| **A role given for one organization or group gives no rights.** `role-organization-admin` therefore has no effect. | Read | Give roles for the tenant. |
| The status of an organization is only recorded. Its members keep what their roles allow. | Read | Remove their roles. |
| Subscription changes need an existing subscription, but nothing creates one. | Read | Insert the row with SQL. |
| Accepting an invitation makes the user a member of the tenant, but gives no permissions in it. | Read | [Assign a role](./expert/admin-operations.md#give-a-role) as well. |
| A role with an end date does not limit someone who may give roles: they can give the same role again without one. | Read | When you end such access, also check the role assignments of that tenant's users. |
| The role on an invitation is not checked when it is issued. With a misspelt role the user gets an account, but no membership. | Read | Use exactly `owner`, `admin` or `member`. |

## Operations

| What happens | Basis | What you can do |
|---|---|---|
| **`cesauth-migrate import` and `refresh-staging` do not work.** | Read | [Use a D1 export](./deployment/data-migration.md#moving-a-deployment). |
| Redacted exports still contain email addresses in the audit log. | Read | Treat them as personal data. |
| **After audit retention deletes its first rows, "Verify now" reports tampering that did not happen.** The daily check does not have this problem. | Tested | Do not use "Verify now" once rows have been deleted, or set `AUDIT_RETENTION_DAYS = "0"`. By default nothing is deleted before 365 days. If the false alarm is already there, see [When the check fails](./expert/audit-log-hash-chain.md#when-the-check-fails). |
| **An audit event can be lost without a trace** when the database does not answer. The action itself succeeds. | Read | Compare important changes with the log of your deployment tool or ticket. |
| A successful administrator sign-in is not recorded; only a failed one is. | Read | Look for the actions of the token in the audit log. |
| Log lines and audit rows do not carry a request id, so they cannot be matched to each other. | Read | Compare the time, the subject and the client. |
| The shorter retention for introspection events has no effect. They are kept as long as the rest. | Read | Expect more rows if you use `/introspect` heavily. |
| Abandoned authenticator-app enrolments are cleaned up only on some days. | Read | [Delete them by hand](./deployment/totp.md#unfinished-enrolments). |
| The TOTP key cannot be rotated without everyone enrolling again. | Read | [Plan for it](./deployment/totp.md#replacing-the-encryption-key). |

If you find something that belongs here, please open an issue. If it could
be used to attack a deployment, follow the
[security policy](https://github.com/nabbisen/cesauth/blob/main/.github/SECURITY.md)
instead.
