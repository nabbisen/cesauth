# Endpoints

An overview by purpose. [Route contracts](../expert/route-contracts.md) lists
every single route with its audit event and CSRF rule.

## For applications

| Method | Path | Purpose |
|---|---|---|
| GET | `/.well-known/openid-configuration` | Discovery |
| GET | `/jwks.json` | Public keys |
| GET | `/authorize` | Start signing a user in |
| POST | `/token` | Exchange a code; refresh |
| POST | `/revoke` | Revoke a refresh token (RFC 7009) |
| POST | `/introspect` | Check a token (RFC 7662). Confidential clients only. [Limited](../known-limitations.md#signing-in). |
| GET, POST | `/userinfo` | Claims of the user. [Does not work yet.](../known-limitations.md#signing-in) |

See [Integrating an application](../integrating.md).

## For users

| Method | Path | Purpose |
|---|---|---|
| GET | `/`, `/login` | Sign-in page |
| POST | `/logout` | Sign out. Must come from the same site. |
| POST | `/magic-link/request`, `/magic-link/verify` | Sign in with a mailed code |
| POST | `/webauthn/authenticate/start`, `…/finish` | Sign in with a passkey |
| POST | `/webauthn/register/start`, `…/finish` | Add a passkey. Requires a session. |
| GET, POST | `/me/security/…` | Security page: sessions, authenticator app, recovery codes, account deletion |
| GET, POST | `/accept-invite` | Open an invitation |

## For trial visitors

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/anonymous/begin` | Create a trial user and return its token |
| POST | `/api/v1/anonymous/promote` | Turn it into a normal user by confirming an address |

## For operators

These need an [admin token](../expert/admin-console.md#admin-tokens): as
`Authorization: Bearer …`, or as the cookie set by `/admin/login`. A token
bound to a tenant user is for `/admin/t/…` only; the other routes answer
`403`.

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/admin/login` | Sign in to the console |
| POST | `/admin/users` | Create a user |
| DELETE | `/admin/sessions/:id` | End a session |
| | `/admin/console/…` | [Admin console](../expert/admin-console.md) |
| | `/admin/tenancy/…` | [Tenancy console](../expert/tenancy.md#the-tenancy-console) |
| | `/admin/t/:slug/…` | [A tenant's own admin area](../expert/tenancy.md#the-tenant-admin-area) |

### `/api/v1`

Reading needs any role, changing needs `operations`. JSON in and out.

| Path below `/api/v1` | Methods |
|---|---|
| `/tenants` | GET, POST |
| `/tenants/:tid` | GET, PATCH |
| `/tenants/:tid/status` | POST |
| `/tenants/:tid/organizations` | GET, POST |
| `/tenants/:tid/organizations/:oid` | GET, PATCH |
| `/tenants/:tid/organizations/:oid/status` | POST |
| `/tenants/:tid/groups` | GET, POST |
| `/groups/:gid` | DELETE |
| `/tenants/:tid/memberships` | GET, POST |
| `/organizations/:oid/memberships` | GET, POST |
| `/groups/:gid/memberships` | GET, POST |
| `/tenants/:tid/memberships/:uid`, and the same for the other two | DELETE |
| `/role_assignments` | POST |
| `/role_assignments/:id` | DELETE |
| `/users/:uid/role_assignments` | GET |
| `/tenants/:tid/subscription` | GET |
| `/tenants/:tid/subscription/plan`, `…/status` | POST |
| `/tenants/:tid/subscription/history` | GET |

Examples are in [Admin operations](../expert/admin-operations.md).

## Development only

| Method | Path | Purpose |
|---|---|---|
| GET | `/__dev/audit` | Read the audit log |
| POST | `/__dev/stage-auth-code/:handle` | Insert an authorization code for a test |

They answer `404` unless `WRANGLER_LOCAL` is exactly `"1"`. **Never set that
on a server.**
