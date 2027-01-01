# Admin operations

Tasks for the people who run cesauth: users, tenants, roles, invitations,
deletions and tokens. For registering applications, see
[Integrating an application](../integrating.md). For faults, see the
[Runbook](../deployment/runbook.md).

## Before you start

```sh
export PATH="$PWD/node_modules/.bin:$PATH"
B=https://auth.example.com
read -rs ADMIN && export ADMIN          # paste an admin token
api() { curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
q()   { wrangler d1 execute cesauth --remote --command "$1"; }
```

Changing anything needs a token with the role `operations` or higher,
unless stated otherwise. Every change is recorded in the
[audit log](./audit-log-hash-chain.md).

## Users

**Create one:**

```sh
api -X POST "$B/admin/users" \
  -d '{"email":"alice@example.com","display_name":"Alice"}'
```

The answer contains the `id`. The user is placed in the default tenant. A
user who signs in by magic link for the first time is created
automatically, so this is only needed when you want the id beforehand.

**Find one:**

```sh
q "SELECT id, tenant_id, status, account_type FROM users WHERE email = 'alice@example.com';"
```

There is no screen or API to list, edit or disable users.

### End a user's sessions

```sh
q "SELECT session_id, datetime(created_at,'unixepoch') AS started, client_id
   FROM user_sessions WHERE user_id = 'USER_ID' AND revoked_at IS NULL;"
api -X DELETE "$B/admin/sessions/SESSION_ID"
```

The role `security` is enough. `204` means done. Applications keep their
refresh tokens until those expire.

## Account deletion

Users ask for it themselves on `/me/security`. The account is deleted 30
days later by the daily task. Until then the user can cancel it on
`/me/security`. In the tenant's area,
`/admin/t/<slug>/deletion-requests`, it can be cancelled or carried out at
once by someone with the permission `user:delete`; only they see the two
buttons. `role-tenant-admin` does not have it; `role-system-admin`,
[given](#give-a-role) for the tenant by the operator, does.

| Removed | Kept |
|---|---|
| The user, passkeys, authenticator apps, memberships, roles, consents | The deletion request, as proof |
| The address in old invitations, which is replaced by a placeholder | Audit rows, until retention removes them. They can contain the address. |

The audit event `deletion_executed` says whether the address in invitations
was replaced: `scrub:scrubbed`, `scrub:no_email_on_file` or `scrub:failed`.
If it failed, replace the address in `invitation_tokens` by hand.

Deleting an account does **not** end its sessions or refresh tokens. End the
sessions first, as above.

To delete an account without a request from the user, end the sessions and
then run `DELETE FROM users WHERE id = 'USER_ID';`. This leaves no trace in
the audit log, so record it elsewhere.

## Tenants

**Create one.** The owner must already exist:

```sh
api -X POST "$B/api/v1/tenants" \
  -d '{"slug":"acme","display_name":"Acme Corp","owner_user_id":"USER_ID"}'
```

`owner_home` in the answer tells you whether the owner was also moved from
the default tenant into this one. Without that, they cannot use the tenant's
own admin area.

**Suspend, restore or delete:**

```sh
api -X POST "$B/api/v1/tenants/TENANT_ID/status" -d '{"status":"suspended"}'
```

In the console, open the tenant from
[`/admin/tenancy`](./tenancy.md#the-tenancy-console) and follow **Change
status**. A deleted tenant is restored the same way: it stays in the list.

The values are `pending`, `active`, `suspended` and `deleted`, in lower
case. `deleted` only marks the tenant; nothing is removed.

> **This does not stop the tenant's users from signing in.** To cut off
> access, also end their sessions and block them in your applications. See
> [Known limitations](../known-limitations.md#tenants-and-users).

**Organizations, groups and members:**

```sh
api -X POST "$B/api/v1/tenants/TENANT_ID/organizations" -d '{"slug":"eng","display_name":"Engineering"}'
api -X POST "$B/api/v1/tenants/TENANT_ID/groups" -d '{"parent_kind":"tenant","slug":"all-staff","display_name":"All staff"}'
api -X POST "$B/api/v1/tenants/TENANT_ID/memberships" -d '{"user_id":"USER_ID","role":"member"}'
api "$B/api/v1/tenants/TENANT_ID/memberships"
```

Adding someone as a member does not move them out of their home tenant. All
endpoints are in the [Endpoint reference](../appendix/endpoints.md). The
same tasks can be done in the console at
[`/admin/tenancy`](./tenancy.md#the-tenancy-console).

## Give a role

```sh
api -X POST "$B/api/v1/role_assignments" -d '{
  "user_id": "USER_ID",
  "role_id": "role-tenant-admin",
  "scope":   {"scope": "tenant", "tenant_id": "TENANT_ID"}
}'
api "$B/api/v1/users/USER_ID/role_assignments"
api -X DELETE "$B/api/v1/role_assignments/ASSIGNMENT_ID"
```

[Tenancy](./tenancy.md#roles) lists the roles. An assignment can end by
itself: add `"expires_at"` in Unix seconds.

## Set up a tenant administrator

1. Create the user and the tenant, as above.
2. Give them `role-tenant-admin` for the tenant.
3. With a `super` token, open
   `/admin/tenancy/users/USER_ID/tokens/new`, choose the role `read_only`,
   and create a token.
4. Send them the token over a safe channel. They sign in at `/admin/login`,
   which takes them to `/admin/t/<slug>`.

The token works only in that tenant's area. What the person may do there
comes from the assignment in step 2, not from the token's role.

In the tenant's area, a person can give or revoke a role only if they hold
every permission in it for that tenant themselves, and never an assignment of
scope `system`.

## Invitations

A tenant administrator invites people at `/admin/t/<slug>/invitations`. The
mail contains a link that is valid for 72 hours. After opening it, the
person signs in with a magic-link code, and becomes a member of the tenant.

- A new user's home is the inviting tenant. An existing user keeps their
  home tenant and becomes an additional member.
- An invitation does not [give a role](#give-a-role).
- Only one invitation per address can be open at a time. Revoke the old one
  first, on the same page.
- If the mail does not arrive, see
  [Mail does not arrive](../deployment/runbook.md#mail-does-not-arrive).

## Subscriptions

```sh
api "$B/api/v1/tenants/TENANT_ID/subscription"
api -X POST "$B/api/v1/tenants/TENANT_ID/subscription/plan"   -d '{"plan_id":"plan-pro"}'
api -X POST "$B/api/v1/tenants/TENANT_ID/subscription/status" -d '{"status":"past_due"}'
```

These answer `404` until the tenant has a subscription, and nothing in
cesauth creates the first one. Do it once with SQL:

```sh
q "INSERT INTO subscriptions
     (id, tenant_id, plan_id, lifecycle, status, started_at, status_changed_at, updated_at)
   VALUES (lower(hex(randomblob(16))), 'TENANT_ID', 'plan-free', 'paid', 'active',
           unixepoch(), unixepoch(), unixepoch());"
```

Without a subscription, a tenant has no limits.

## Admin tokens

Create tokens in the console: [Admin tokens](./admin-console.md#admin-tokens).
Listing and disabling them is done here:

```sh
q "SELECT id, name, role, user_id, datetime(last_used_at,'unixepoch') AS last_used
   FROM admin_tokens WHERE disabled_at IS NULL;"
api -X POST "$B/admin/console/tokens/TOKEN_ID/disable"      # needs a super token
```

You cannot disable the token you are using. A disabled token cannot be
enabled again; create a new one.

If a token may have leaked, follow
[An admin token leaked](../deployment/runbook.md#an-admin-token-leaked).

## Signing keys

See [Secrets](../deployment/secrets.md#jwt-signing-key).
