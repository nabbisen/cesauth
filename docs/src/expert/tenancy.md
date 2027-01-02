# Tenancy

cesauth can serve several customers, called **tenants**, from one
deployment. A deployment for a single organisation can ignore this: all
users are in the tenant `tenant-default`, and nothing else is needed.

For the commands, see [Admin operations](./admin-operations.md).

> **Check whether this is enough for you.** Tenants are a way to organise
> users and administrators. They do not yet keep customers apart strictly
> enough for customers who do not trust each other. Tokens do not name the
> tenant, [suspension does not stop sign-in](../known-limitations.md#tenants-and-users),
> and all applications are shared by all tenants.

## The model

```text
Tenant ─┬─ Organization ── Group
        ├─ Group
        ├─ Members (users)
        └─ Subscription ── Plan
```

| Term | Meaning |
|---|---|
| **Tenant** | The outermost unit, usually one customer. Has a unique slug. |
| **Organization** | A part of a tenant, such as a department. Slugs are unique within the tenant. |
| **Group** | A set of users, directly under a tenant or under an organization |
| **Home tenant** | The one tenant a user belongs to, `users.tenant_id` |
| **Membership** | An additional link between a user and a tenant, organization or group. A user can have many. |

Organizations and groups have a column for a parent of the same kind, but
nesting is not implemented.

Registered applications (`oidc_clients`) belong to the deployment, not to a
tenant.

### Tenant status

| Status | Meaning |
|---|---|
| `pending` | Created, not in use yet |
| `active` | Normal |
| `suspended` | New organizations are refused, new groups are not. **Sign-in still works.** |
| `deleted` | Hidden from lists. All data is kept. **Sign-in still works.** |

### Kinds of user

`users.account_type` describes what an account is. It never gives any
rights.

| Type | Used for |
|---|---|
| `human_user` | A person |
| `anonymous` | A trial visitor without an address; removed after 7 days unless they add one ([ADR-004](./adr/004-anonymous-trial-promotion.md)) |
| `service_account` | A machine. Reserved; there is no sign-in for it. |
| `system_operator` | A person who runs cesauth. A label only. |
| `external_federated_user` | Reserved for sign-in through another identity provider, which does not exist yet |

## Authorization

In a tenant's own admin area, a person may do something if one of their
**role assignments** covers the place and its **role** contains the
**permission**.

### Roles

| Role id | For | May |
|---|---|---|
| `role-tenant-admin` | A tenant's administrators | Everything in the tenant except suspending or deleting it, deleting users, and changing the subscription |
| `role-tenant-readonly` | Auditors, support | Read |
| `role-organization-admin` | A department's administrators | Manage one organization, its groups and members |
| `role-organization-member` | Ordinary members | Read the organization |
| `role-system-admin` | | All 27 permissions |
| `role-system-readonly` | | Read everywhere |

The 27 permissions have names like `organization:create` and are listed in
the `permissions` table and in `PermissionCatalog`
(`crates/core/src/authz/types.rs`). The table can hold roles that belong to
one tenant, but there is no screen or API to create them.

The two system roles do **not** open the operator console. That depends on
the [role of the admin token](./admin-console.md#roles), a separate system.

### Scopes

An assignment is valid for one place:

```json
{"scope": "tenant", "tenant_id": "…"}
```

The kinds are `system`, `tenant`, `organization`, `group` and `user`.
An assignment is meant to cover its place and everything inside it. **That is
not so today.** `system` covers everything, but every other scope covers only
exactly that one thing, and all forms in the tenant admin area ask about the
tenant.

An assignment of `role-organization-admin` for one organization is therefore
stored, but gives no rights. Assign roles at tenant level for now. This is a
defect and not the design; see [Requirements](./requirements.md#permissions).

### In code

`check_permission` in `crates/core/src/authz/service.rs` decides. It only
reads, and answers *allowed*, or *denied* with a reason: `NoAssignments`,
`ScopeMismatch`, `PermissionMissing` or `Expired`. The audit row for a
refusal is `admin_login_failed` and names the permission, not the reason.

`/api/v1` and the operator console do not use it. They check the admin
token's role with `role_allows`.

## Plans and subscriptions

| Plan id | Users | Organizations | Groups |
|---|---|---|---|
| `plan-free` | 5 | 1 | 10 |
| `plan-trial` | 50 | 5 | 50 |
| `plan-pro` | 100 | 10 | 100 |
| `plan-enterprise` | no limit | no limit | no limit |

A **plan** lists features and limits. A **subscription** links a tenant to
one plan and has two independent properties: the phase (`trial`, `paid`,
`grace`) and the status (`active`, `past_due`, `cancelled`, `expired`).
`subscription_history` records every change.

What is and is not enforced:

- Creating an organization or a group through the API beyond the limit gives
  `409 {"error":"quota_exceeded:max_organizations"}`.
- The number of users is **not** checked.
- The status has **no effect**: the limits of an expired subscription still
  apply, and nothing else changes.
- A tenant without a subscription has no limits. New tenants have none; see
  [Subscriptions](./admin-operations.md#subscriptions).
- Limits are read from the plan each time. Editing a plan changes them for
  everyone who has it.
- The features are stored, but nothing in cesauth reads them.

cesauth does not calculate prices or send invoices.

## The tenancy console

`/admin/tenancy` is for operators: they see and change all tenants.
Reading works with any admin role; changing needs `operations`.

The first page counts the tenants by status: pending, active, suspended,
deleted and their sum. If they cannot be read, it shows no number at all.

The list of tenants shows every tenant, deleted ones too. A tenant's page
shows the tenant, its subscription, its organizations (deleted ones too), the
groups directly under it and its members. Long lists come 50 rows at a time,
with **Show more**. From that page you can change the tenant's status, create
organizations and groups, add and remove members, open a member's roles and,
where there is a subscription, change its plan and status. A role that may not
change anything sees no links to do so.

A user whose home is the tenant belongs to it without being listed as a
member. The page shows how many there are.

Organizations have their own page. Groups have none yet. Changes that are
hard to undo show a preview and ask for confirmation.

## The tenant admin area

`/admin/t/<slug>` is for a tenant's own administrators. It requires an admin
token that is bound to a user whose **home** is this tenant. Operators' own
tokens do not work here, and a tenant user's token works nowhere else, by
design ([ADR-003](./adr/003-system-admin-from-tenant-view.md)).

| Page | Purpose |
|---|---|
| `/users`, `/users/<id>/role_assignments` | Members and their roles |
| `/organizations` | Organizations and their groups |
| `/invitations` | [Invite people](./admin-operations.md#invitations) |
| `/deletion-requests` | [Pending account deletions](./admin-operations.md#account-deletion) |
| `/subscription` | The plan, read-only |

Some buttons are shown even to people who may not use them; they get `403`.

## Where tenants are separated

Rows in `organizations`, `groups`, `invitation_tokens`, `subscriptions` and
`users` carry a `tenant_id`, and unique keys keep one tenant's slugs from
clashing with another's. These tables do not have one: memberships of
organizations and groups, role assignments, sessions, consents, grants,
clients and the audit log. For them, the code has to check the tenant in
each handler. Keep that in mind when you write one.

## Source

- `crates/core/src/tenancy/`, `authz/`, `billing/`: the model
- `crates/backend/src/routes/api_v1/`: the API
- `crates/backend/src/routes/admin/{tenancy_console,tenant_admin}/`: the
  screens' routes
- `crates/adapter-test/src/tenancy/tests.rs`: the whole flow as a test
