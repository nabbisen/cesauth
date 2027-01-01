# Requirements

What cesauth **must** do, and whether it does. The other pages describe what
the code does today. When the two differ, the difference is either a defect
or a recorded decision, and this page says which.

**Tests come from this page, the decision records and the RFCs, not from the
code.** A test written from the code also passes when the code is wrong.

| State | Meaning |
|---|---|
| **Met** | Confirmed in the code, for 0.112.0 |
| **Partly**, **Not met** | A gap. The note says what is missing. |
| **Changed** | A later decision replaced the requirement |
| **Open** | Two decisions contradict each other, or none was made |

The requirements were first written for 0.78.13 and are restated here in
short. To change one, use a decision record or an RFC, and update this page
in the same commit.

## Principles

| Requirement | State | Note |
|---|---|---|
| Signing in, permissions, billing and organizations are separate parts | Met | Separate modules in `core` |
| The kind of a user (`account_type`) never gives rights | Met | It is read only for trial users |
| Membership is a relation, not a property of the user | Met | Three membership tables. The home tenant is a column. |
| A plan and a subscription are different things | Met | |
| `core` contains no Cloudflare types | Met | |
| KV is never the only place of something that must be right | Met | [Storage](./storage.md) |
| Breaking changes come with a way to migrate | Changed | While the version is `0.x`, the changelog names what to do. See [Releasing](./releasing.md#version-level). |

## Tenants, organizations and groups

| Requirement | State | Note |
|---|---|---|
| A tenant can be created, renamed, suspended, restored and deleted; deleting keeps the data | Partly | No screen renames one. Suspending and deleting [do not stop sign-in](../known-limitations.md#tenants-and-users). |
| One tenant can be stopped without touching the others | Partly | The same gap |
| A tenant has its own sign-in rules: allowed methods, required second factor | Not met | Nothing exists. Settings are for the whole deployment. |
| A tenant has its own name and look on the sign-in pages | Not met | Nothing exists |
| An organization has its own administrators, limited to it | **Not met** | The role can be assigned but gives no rights. [RFC 190](https://github.com/nabbisen/cesauth/blob/main/rfcs/accepted/190-requirements-the-code-does-not-meet.md) |
| Organizations and groups can be nested later without a new schema | Met | The parent columns exist and are not used |
| Groups are deleted by marking them, never by removing the row | Met | |
| References across tenants are refused by the database | Partly | Only for groups: their organization and parent group. Members, parent organizations and role assignments are not covered. The tenant area checks the user's tenant itself; the operator console and `/api/v1` do not. |

## Users

| Requirement | State | Note |
|---|---|---|
| A user can be invited, registered, suspended, restored and deleted | Partly | Suspending and restoring do not exist |
| A user can belong to several organizations and groups | Met | |
| An invitation link is signed and valid for 7 days | Partly | The link is not signed; it carries a random id. It is valid for 72 hours. |
| An invitation mail says who invites, and to what | Not met | It has the text of a sign-in code |
| Deleting one's own account asks for the address to be typed | Not met | One click. The 30 days in which it can be cancelled do exist. |
| Trial users are removed after a fixed time | Changed | 7 days instead of 24 hours ([ADR-004](./adr/004-anonymous-trial-promotion.md)) |
| A trial user cannot be given a role above their own account | Not met | Nothing refuses it |
| A service account gets its own tokens, without a person | Not met | The account type exists, but `/token` has no `client_credentials` grant |

## Permissions

| Requirement | State | Note |
|---|---|---|
| Everything is refused unless a role allows it | Met | |
| Scopes go from wide to narrow: system, tenant, organization, group, user. **A role covers its scope and everything inside it.** | **Not met** | Only `system` reaches down. The rest match exactly one thing. [RFC 190](https://github.com/nabbisen/cesauth/blob/main/rfcs/accepted/190-requirements-the-code-does-not-meet.md) |
| One function decides, and no route decides for itself | Changed | Two systems: `check_permission` in the tenant area, `role_allows` for admin tokens. See [Security model](./security.md#two-authorization-systems). |
| The question is asked for the thing that is changed | **Not met** | All 18 checks ask about the tenant. RFC 190 |
| Permissions are defined in one place | Met | `PermissionCatalog`, with a test against the database |
| Operators sign in like other users and have a role | Changed | They use admin tokens ([ADR-002](./adr/002-user-as-bearer-mechanism.md)) |

## Signing in

| Requirement | State | Note |
|---|---|---|
| No passwords | Met | |
| A passkey is offered first, a magic link as the fallback | Partly | No page [adds a passkey](../known-limitations.md#signing-in) |
| No second code is asked for after a passkey, **because the device has verified the user** | **Not met** | The second code is skipped, but the device's answer is not checked. RFC 190 |
| A magic-link code has 8 characters, works once and is stored as a hash | Met | |
| The mail says how long the code is valid, and that it can be ignored | Partly | It says only that the code expires shortly |
| Turnstile is optional, and asked for after repeated failures | Not met | [Asked for even when not set up](../known-limitations.md#signing-in) |
| Signing in works without JavaScript | **Not met** | `/` and `/login` need it; the later steps do not ([View rendering policy](./view-rendering-policy.md), RFC 131) |
| It is clear to which tenant a user signs in | Open | Addresses are unique per tenant, but signing in looks an address up without one |
| Recovery codes are shown once, and the user is warned when few are left | Met | |
| The result of an action is shown to the user | Not met | [Messages are stored but never shown](../known-limitations.md#signing-in) |

## Sessions and tokens

| Requirement | State | Note |
|---|---|---|
| Authorization code with PKCE is the only flow | Met | |
| A refresh token that comes back a second time ends its whole family | Met | [ADR-011](./adr/011-refresh-token-reuse-hardening.md) |
| 30 minutes without use end a session, checked on every request | Partly | Not at `/authorize` |
| A session ends after 24 hours at the latest, unless configured otherwise | **Not met** | The default is still 7 days. The owner replaced the earlier 8 hours on 2026-12-30; RFC 190, §5. |
| An application can ask only about its own tokens at `/introspect` | Changed | Only if its `audience` is set ([ADR-014](./adr/014-token-introspection.md)) |
| A client gets only the scopes it was registered with | Not met | [Not enforced](../known-limitations.md#tokens-and-sessions) |

## Audit log

| Requirement | State | Note |
|---|---|---|
| Every privileged action writes an event | Partly | Every route that changes something has a handler that writes one. Not recorded: a successful administrator sign-in, and a refusal because of a low admin role. Found by reading; [RFC 123](https://github.com/nabbisen/cesauth/blob/main/rfcs/proposed/123-audit-event-completeness.md) would prove it. |
| Rows are linked by hashes, checked daily, and never changed | Met | [Audit log](./audit-log-hash-chain.md) |
| An event is never lost silently | **Not met** | Most failed writes leave no trace. RFC 190 |
| An event names the request it belongs to | **Not met** | The column is always empty. RFC 190 |
| An event names who acted and who was affected | Met | Since 0.103.0 |
| An event has a scope and a result | Not met | Part of the kind or of `reason`, not searchable |
| Changes record the value before and after | Partly | Only for storage settings |
| Events can be searched by person, kind and time | Met | |
| Retention follows the tenant's plan | Not met | One period for the deployment |
| Codes, tokens and keys are never written | Met | |

## Plans

| Requirement | State | Note |
|---|---|---|
| A plan limits users, organizations and groups | Partly | Users are not counted |
| A plan switches features on and off | Not met | The list is stored and never read |
| A trial or subscription that ends has an effect | Not met | The status is only recorded |

## Interfaces

| Requirement | State | Note |
|---|---|---|
| All pages exist in English and Japanese | Partly | Many server-rendered pages are not translated ([Languages](./i18n.md)) |
| The operator console is in Japanese only | Changed | It is translated too, by decision of the owner (RFC 185) |
| Lists are returned page by page | Partly | The audit log, and the tenant list and tenant page of the tenancy console. Other lists are not. |
| An API error has a code and a message | Partly | Only a code |
| A page that fails shows a page; an API that fails answers JSON | Partly | Several admin forms answer with plain text |
| Request bodies over 1 MiB are refused with 413 | Not met | No limit of our own |
| Every form that changes something has a CSRF token | Partly | Some admin routes rely on the cookie alone (RFC 152) |
| Operators see when each daily task ran and how it ended | Partly | Stored in KV, but no screen shows it |
| Messages use plain words and show no internal detail | Partly | Some forms show an internal code ([Interface principles](./interface-principles.md#errors)) |
| Pages show what the task needs; details are extra | Partly | [Interface principles](./interface-principles.md). Not reviewed page by page. |
| Pages meet WCAG 2, level AA | Partly | Tested for `/` and `/login` only ([Accessibility](./interface-principles.md#accessibility)) |
| Pages and private answers are never cached (`no-store`); the discovery document and the keys for five minutes | Partly | `/api/v1` sends no cache header, also where the answer holds a trial user's token |
| Signing out works only by `POST` | Met | |
| Development routes do not exist on a deployed Worker | Met | They answer 404 unless `WRANGLER_LOCAL` is `1` |

## Never do this

A change that does one of these is refused:

- decide what someone may do from `account_type`;
- treat an organization as a subscription, or a group as a role;
- treat a trial user as a permanent one;
- leave out the audit event of a privileged action;
- blur the border between tenants to make a screen easier;
- put decisions into an adapter, or Cloudflare types into `core`;
- store or log a code or secret in plain text (the
  [local development mailer](../deployment/email-delivery.md#local-development)
  is the only exception);
- rebuild a database table without rebuilding the tables that refer to it.

## "Spec" numbers in the code

Some comments and older RFCs cite a "spec" with a section number, such as
"spec §9.2". They mean two earlier papers that are not published, with
different numbering, so the numbers cannot be looked up. This page takes
their place. Replace such a comment with the rule itself when you touch it.
