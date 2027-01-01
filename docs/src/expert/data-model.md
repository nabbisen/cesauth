# Data model

Long-lived data is in a D1 database (SQLite). Short-lived state that must
never be read twice or out of order is in Durable Objects. See
[Storage responsibilities](./storage.md) for the reasons.

The migrations in `migrations/` are the authority. To see the schema as it
is in your database:

```sh
wrangler d1 execute cesauth --local --command \
  "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name;"
```

Times are Unix seconds. Lists such as `redirect_uris` are JSON text.

## Overview

```mermaid
erDiagram
    tenants ||--o{ users : "home of"
    tenants ||--o{ organizations : contains
    tenants ||--o{ groups : contains
    organizations ||--o{ groups : contains
    tenants ||--o{ invitation_tokens : issues
    tenants ||--o{ subscriptions : has
    plans ||--o{ subscriptions : defines
    subscriptions ||--o{ subscription_history : records
    users ||--o{ user_tenant_memberships : ""
    users ||--o{ user_organization_memberships : ""
    users ||--o{ user_group_memberships : ""
    tenants ||--o{ user_tenant_memberships : ""
    organizations ||--o{ user_organization_memberships : ""
    groups ||--o{ user_group_memberships : ""
    users ||--o{ role_assignments : has
    roles ||--o{ role_assignments : ""
    users ||--o{ authenticators : "passkeys"
    tenants ||--o{ authenticators : ""
    users ||--o{ totp_authenticators : ""
    users ||--o{ totp_recovery_codes : ""
    users ||--o{ user_sessions : ""
    users ||--o{ consent : ""
    users ||--o{ grants : ""
    oidc_clients ||--o{ consent : ""
    oidc_clients ||--o{ grants : ""
    users ||--o{ anonymous_sessions : ""
```

## D1 tables

### Users and sign-in

| Table | Holds |
|---|---|
| `users` | One row per person. `tenant_id` is the home tenant; `email` is unique within it. |
| `authenticators` | Passkeys: credential id, public key, use counter |
| `totp_authenticators` | Authenticator apps. The secret is encrypted; `confirmed_at` is empty until setup is finished. |
| `totp_recovery_codes` | Hashes of recovery codes |
| `anonymous_sessions` | Hashes of trial visitors' tokens |
| `user_sessions` | An **index** of sessions, used for listing. The session itself is a Durable Object. |
| `deletion_requests` | Requests to delete an account. Kept after the account is gone. |

### Applications

| Table | Holds |
|---|---|
| `oidc_clients` | Registered applications. They belong to the deployment, not to a tenant. |
| `consent` | Which scopes a user accepted for a client |
| `grants` | Tokens issued: user, client, scopes, time |
| `jwt_signing_keys` | **Public** keys. The private key is a Worker secret. |

### Tenancy

| Table | Holds |
|---|---|
| `tenants`, `organizations`, `groups` | The hierarchy. Slugs are unique per tenant. |
| `user_tenant_memberships`, `user_organization_memberships`, `user_group_memberships` | Who belongs where |
| `invitation_tokens` | Open and past invitations |
| `permissions`, `roles`, `role_assignments` | See [Authorization](./tenancy.md#authorization) |
| `plans`, `subscriptions`, `subscription_history` | See [Plans](./tenancy.md#plans-and-subscriptions) |

### Operation

| Table | Holds |
|---|---|
| `admin_tokens` | Hashes of admin tokens. `user_id` is set for a tenant administrator's token. |
| `admin_thresholds`, `bucket_safety_state`, `cost_snapshots` | Data for unfinished console screens |
| `audit_events` | The [audit log](./audit-log-hash-chain.md), one chained row per event |
| `schema_meta` | The schema version |

## What happens on deletion

Deleting a row in `users` also deletes everything in the first and third
group that points to it, and the user's consents and grants. These rows
stay: `deletion_requests`, `audit_events`, `subscription_history`, admin
tokens, and any row that only names the user as its author, such as
`granted_by`.

An organization that still contains groups cannot be deleted. In practice
tenants, organizations and groups are not deleted at all, but marked with a
status.

## Durable Objects

| Class | One object per | Holds | Ends |
|---|---|---|---|
| `AuthChallenge` | Challenge id | A single-use step: authorization code, WebAuthn challenge, magic-link code, pending sign-in | When used, or by an alarm |
| `ActiveSession` | Session id | User, client, times, whether it was ended | See [Sessions](./sessions.md) |
| `RefreshTokenFamily` | Family id | The current and past refresh token ids | See [Tokens](./oidc-tokens.md) |
| `RateLimit` | Counted key | A counter for one fixed time window | When the next window starts |

## Migrations

| Migration | First release | Purpose |
|---|---|---|
| 0001 | first schema | Users, clients, consents, signing keys, audit |
| 0002 | 0.3.0 | Admin console |
| 0003 | 0.5.0 | Tenancy, roles, plans |
| 0004 | 0.6.0 | Gives existing users a tenant |
| 0005 | 0.11.0 | Admin tokens bound to users |
| 0006 | 0.16.0 | Trial visitors |
| 0007 | 0.26.0 | TOTP |
| 0008 | 0.32.0 | Audit chain |
| 0009 | 0.35.0 | Session index |
| 0010 | 0.50.0 | Audience of a client |
| 0011 to 0015 | 0.53.0 | Membership permissions, cascading deletes, keys per tenant, indexes, request ids |
| 0016, 0017 | 0.55.0 | Repairs to foreign keys |
| 0018, 0019 | 0.56.0 | Invitations, deletion requests |
| 0020 | 0.58.0 | Tenant of a passkey. [Corrected in 0.112.0.](../deployment/migration-procedures.md#migration-0020-and-existing-passkeys) |
| 0021 | 0.103.0 | Actor column in the audit log |
