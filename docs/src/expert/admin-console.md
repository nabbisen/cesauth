# Admin console

The console at `/admin/console` is for the people who run cesauth. End
users never see it. Administrators of one tenant have their own area,
described in [Tenancy](./tenancy.md#the-tenant-admin-area).

Several screens are still placeholders. Until they are built, use the
commands in [Admin operations](./admin-operations.md).

## Signing in

There are no user accounts here. You sign in with an **admin token**:

1. Open `/admin/login`.
2. Paste the token.
3. Check the name and role on the next page, and confirm.

The token is kept in a cookie for 12 hours. There is no sign-out button;
close the browser and clear the cookie if you share the computer.

> The page puts the token in the address (`/admin/login?token=…`) for one
> step, so it stays in the browser history. Do not sign in on a computer
> you do not trust, and never send such a link to anyone.

Scripts send `Authorization: Bearer <token>` instead.

## Roles

Each token has one role:

| Can… | `read_only` | `security` | `operations` | `super` |
|---|:-:|:-:|:-:|:-:|
| See every screen, search and export the audit log, run "Verify now" | ✓ | ✓ | ✓ | ✓ |
| End a user's session | | ✓ | ✓ | ✓ |
| Acknowledge an audit alarm | | ✓ | ✓ | ✓ |
| Record that a bucket was checked | | ✓ | ✓ | ✓ |
| Create users | | | ✓ | ✓ |
| Manage clients and tenants | | | ✓ | ✓ |
| Edit bucket records and thresholds | | | ✓ | ✓ |
| Create and disable admin tokens | | | | ✓ |

Even `read_only` can export the audit log, which contains personal data.

The table is `role_allows` in `crates/core/src/admin/policy.rs`.

## Admin tokens

| Token | Role | Stored |
|---|---|---|
| `ADMIN_API_KEY` | `super` | As a Worker secret. Shown as `super-bootstrap` in the audit log. |
| Tokens you create | Any | As a SHA-256 hash in `admin_tokens`. The token itself is shown once. |

Use `ADMIN_API_KEY` to create a named token for each person, and then only
in emergencies. Otherwise the audit log cannot tell who did something.

To create one, open **Tokens → create new**, and choose a role and a name.
[Admin operations](./admin-operations.md#admin-tokens) shows how to list and
disable tokens, which the console cannot do.

A token can also be bound to a tenant user, for
[that tenant's own area](./tenancy.md#the-tenant-admin-area). The console,
`/admin/tenancy`, `/api/v1` and the other operator routes answer `403` to
such a token, whatever its role. That refusal is not recorded.

A refused token is recorded as `admin_login_failed` with the reason
`missing_bearer`, `unknown_token` or `disabled_token`. Being refused because
the role is too low is **not** recorded.

## Screens

| Path | State |
|---|---|
| `/admin/console` | Menu |
| `/admin/console/audit` | **Works.** Search and export the [audit log](./audit-log-hash-chain.md). |
| `/admin/console/audit/chain` | **Works.** Audit check, alarm and acknowledgement. |
| `/admin/console/clients` | **Works.** Create, edit and delete clients; replace secrets. |
| `/admin/console/tokens` | Creates tokens. Does not list or disable them. |
| `/admin/console/operations` | Lists the daily tasks, without results |
| `/admin/console/cost`, `/safety`, `/config`, `/alerts` | Placeholder: "not yet implemented" |
| `/admin/tenancy/…` | [Tenants](./tenancy.md#the-tenancy-console) |

The console is shown in the language of your browser, Japanese or English.
Some screens are still only in Japanese.

## Bucket records and thresholds

cesauth cannot read the settings of your R2 buckets, because that needs an
account-wide API token, which an authentication server should not hold.
Instead, `bucket_safety_state` stores what a person last confirmed. The
screens that would show it do not exist yet; the endpoints do:

| Request | Role | Does |
|---|---|---|
| `POST /admin/console/safety/<bucket>/verify` | `security` | Records "I checked today" |
| `POST /admin/console/config/<bucket>/preview` | `operations` | Shows what a change would do |
| `POST /admin/console/config/<bucket>/apply` | `operations` | Applies it; needs `"confirm": true` |
| `GET`, `POST /admin/console/config/<bucket>/edit` | `operations` | The same as a form |
| `POST /admin/console/thresholds/<name>` | `operations` | Changes a warning level |

The first three and the last accept only the `Authorization` header. The
table has rows for `AUDIT` and `ASSETS`. `AUDIT` is a leftover: that bucket
has not been used since 0.32.0. No alert is raised from this data today.

## Security headers

The console uses the same headers as the other pages; see
[Security headers](../deployment/security-headers.md). A request without a
valid token gets `401`, and one whose role is too low gets `403`. If the token
cannot be checked because the database does not answer, the request gets
`503`, and no failed sign-in is recorded. That holds for `/api/v1` too.

## Source

- `crates/core/src/admin/`: roles, rules and services
- `crates/adapter-cloudflare/src/admin/`: storage
- `crates/backend/src/routes/admin/`: routes
- `crates/frontend/src/pages/operator/`: screens
