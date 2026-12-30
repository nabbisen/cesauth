# RFC 189 — Finish the tenancy console

**Status.** Accepted by the owner, 2026-12-30. The owner decided on 2026-11-23 that the
console is to be finished; this RFC says what "finished" means and how.
**Tier.** P1 for §3.1, P2 for the rest. **Size.** Medium, in five slices.
**Release.** 0.113.0, minor. No migration.
**Touches.** `/admin/tenancy/…`, the read routes of `/admin/t/…`, and how
links work in the whole browser app.
**Measured at.** `dcea8b4` (0.112.0).

## 1. What "finished" means

An operator can open `/admin/tenancy` and

1. reach every page of the console by clicking, never by typing an address;
2. trust every sentence and every number on it;
3. see everything that exists, including what was deleted and can be restored;
4. see no control that can only be refused.

Today none of the four holds.

## 2. What is wrong today

| # | Finding | Basis |
|---|---|---|
| F1 | **Links from the browser app to pages the Worker renders do not work.** The client router takes over every click on a link of the same site, does not know the address, and shows "Page not found". "Create tenant" shows an empty "Tenant details" page instead, because `tenants/:tid` also matches `tenants/new`. Reloading the page helps. | Tested in Chromium with the current bundle: all 8 such links that could be shown, in the tenancy console and in the tenant area. `rel="external"` made all 8 work. |
| F2 | The tenant page shows nothing about the tenant, only four links. | Read |
| F3 | It offers "Change plan" and "Subscription history" to a tenant without a subscription. Both answer 404. New tenants never have one. | Read |
| F4 | Groups directly under a tenant can be created, but no page shows them. No page shows the members of a group, or links to the forms that add and remove them. | Read |
| F5 | A deleted tenant or organization is in no list. It can be restored only by someone who wrote down the address. Its users can still sign in. | Read |
| F6 | A failed database read looks like a fact: "No role assignments", "No members", "not found". | Read; 54 places in the console, 13 in the tenant area |
| F7 | A failed count is taken as zero before the plan's limit is checked, so the limit is not applied. The tenant area's form for a new group does not check the limit at all. | Read; 3 places and 1 form |
| F8 | The forms say things that are not true. The clearest: "Marking expired causes plan-quota enforcement to fall through to allow-all." The limits stay. | Read against `api_v1/quota.rs` |
| F9 | The read routes check that the caller is an operator, but not `ViewTenancy`. Every role has it today, so nothing is exposed. | Read |
| F10 | `POST …/tenants/:id/suspend` and `/restore` have no caller, no CSRF token, no confirmation and no reason. The status form does the same with all four. | Read |
| F11 | The tenant page prints its CSRF token as text for screen readers. No form on that page uses it. | Read |
| F12 | Two pages of the tenant area link to `/admin/tenancy`, which always refuses a tenant's token: "Access denied" and "Subscription". The first one also says "Access denied" when the page only failed to load. | Read |

F1 has been there since the pages moved to the browser app. No check found it
because each one opens an address directly; nobody clicked.

## 3. Decisions

### 3.1 The browser follows links, not the router (F1)

Every page of cesauth is an address the Worker answers. It checks the
sign-in, chooses the language and sets the title. The router's shortcut skips
all three and saves only a cached download.

**One listener in the browser app** stops a click on a link from reaching the
router. The browser then loads the page as usual. There is nothing to
remember when someone adds a link, and `tenants/new` cannot be mistaken for a
tenant.

Rejected: `rel="external"` on each link (the next one will be forgotten), and
reloading from the "Page not found" page (does not help `tenants/new`).

A link is then only for going somewhere. "Newer" and "Older" in the audit
viewer are `<a href="#">` with a click handler; they become buttons.

**A browser test clicks every link** on every page of the browser app and
checks that the browser asked the Worker for that address. It collects the
links from the page, so there is no list to maintain. The answers are stubs,
so it needs no sign-in and fits the existing suite.

### 3.2 Reading needs `ViewTenancy`, changing needs `ManageTenancy` (F9)

Both exist, and their meaning does not change. The console gets one helper
for reading beside `require_manage`, and every route that returns tenancy
data uses it. The shell of a page contains no data and stays as it is.

The JSON says `can_manage`. Without it, a page shows no buttons and one
sentence that the role can only look. The routes still check.

### 3.3 A failed read is an error (F6, F7)

*A value that could be real never stands in for one we do not have.*

- No `unwrap_or_default()`, `unwrap_or(0)` or `_ => 404` on a database read
  in either console. "Not there" is 404. "Could not read" is 500, with the
  cause in the log.
- If a count for a limit fails, nothing is created. The tenant area's group
  form checks `max_groups` like the other three.
- A browser page tells three cases apart: it does not exist; you are not
  signed in any more (with a link to `/admin/login`); loading failed.

### 3.4 Lists show everything, 50 at a time (F4, F5)

Tenants, organizations, groups and members use the same list:

- 50 rows, then **"Show more"**, which adds the next 50. The page does not
  name the number.
- The Worker reads 51 rows after a key: `slug` for tenants, organizations and
  groups, `user_id` for members. The answer is
  `{"items": […], "next": "<key>" | null}`. There is no total.
- **Deleted tenants and organizations are listed with their status**, in the
  operator console only. Deleted groups are not: they cannot be restored.

This replaces the earlier decision "show 50 and say there are more". It
relied on other pages that list everything. There are none, so the 51st
member could not be removed.

`/api/v1` and the tenant area keep hiding what is deleted.

### 3.5 The tenant page (F2, F3, F11)

| Part | Content |
|---|---|
| Summary | ID, slug, name, status, created, changed, number of users whose home is this tenant |
| Status note | If suspended or deleted: its users can still sign in |
| Subscription | Plan, phase, status, start, end of period and of trial if set, and that only the plan's limits have an effect. Links: change plan, change status, history |
| Organizations | Slug (link), name, status |
| Groups | Slug (link), name |
| Members | User ID (link to the roles), role, since, "Remove" |

- **Without a subscription** it says so, and that no limits apply. It offers
  nothing: plan and history need an existing one. It never tells anyone to
  edit the database or call an API.
- **Members are not all users.** Someone whose home is the tenant needs no
  membership; in `tenant-default` that is almost everybody. Hence the number
  in the summary, and a sentence at the list.
- Each list loads and fails by itself. One failure does not empty the page.
- Actions stand at the part they belong to, not in one block.
- **User IDs, not email addresses.** No operator page shows addresses today,
  and `read_only` tokens can open this one. Finding a user by address is a
  separate question (§5).

### 3.6 Organizations and groups use the same parts (F4)

The organization page moves to the browser app and reuses the lists. A new
page `/admin/tenancy/groups/:gid` shows a group and its members. After adding
or removing a group's member, the operator returns to that page. The page of
a user's roles gets the missing link to "create a token for this user".

### 3.7 The overview: numbers that add up

Tenants by status — pending, active, suspended, deleted — and the total. One
query, an exhaustive `match`, all or nothing. The total equals the number of
rows in the list.

**Not shown:** organizations, groups and plans, because no operator comes
with that question. **Subscriptions per plan** were to stay, but nothing
creates subscriptions, so the table would be all zeros. The old query also
counts ended ones and leaves out archived plans. It comes with the release
that creates subscriptions.

### 3.8 One word per status

One exhaustive `match` in `core` from each enum to its text in the catalogue:
`TenantStatus`, `OrganizationStatus`, `SubscriptionLifecycle`,
`SubscriptionStatus`, `TenantMembershipRole`, `OrganizationRole`. No page
prints a Rust or database name.

### 3.9 What the forms say (F8)

Every sentence in `tenancy_console/forms/` is compared with the code. What is
false is corrected; hints to call an API go. New texts are in the catalogue,
in both languages.

### 3.10 What is removed

- The two routes of F10. Scripts use `POST /api/v1/tenants/:tid/status`.
- The old templates of the overview, the tenant list, the tenant page and the
  organization page, with their tests and the unused counters.
- `tenant_count` in `/admin/tenancy.json`, `csrf_token` in the tenant's
  `detail.json`, and `tenants` in `tenants.json`, which becomes `items`.

These JSON addresses serve cesauth's own pages, not integrations. The
changelog names them all the same.

## 4. Slices

In this order. After each one the console is better than before, and the
release could stop there.

| Slice | Content | Findings |
|---|---|---|
| **A** | Links work, and a test clicks them | F1 |
| **B** | Pages and forms say what is true; read permission; two routes and two dead links removed | F6–F10, F12 |
| **C** | Tenant page, lists, status words | F2, F3, F5, F11 |
| **D** | Overview | — |
| **E** | Organization and group pages | F4, F5 |

A touches the whole browser app and is reviewed alone. If time runs out, E
moves to the next release, and Known limitations says that group members are
not shown.

## 5. Not in this release

| What | Why |
|---|---|
| Create a subscription | Needs decisions about trials and about who sets the plan |
| Suspending really ends access | Security work with its own review. Next release. Until then the page says so. |
| Find a user by address | Shows personal data to more roles; needs its own decision |
| Translate the remaining server-rendered forms | RFC 185 |
| Shared page frame and navigation | RFC 131 |
| New features in the tenant area | Only F1, F6, F7 and F12 are corrected there |

## 6. Acceptance

1. In a real browser: every link of every browser-app page reaches the
   Worker. Without the listener the test fails.
2. Starting at `/admin/tenancy`, every page of the console can be reached by
   clicking.
3. With a failing database, no page shows an empty list, a zero or "not
   found", and nothing is created.
4. The four numbers add up to the total, and to the rows of the list.
5. A tenant with 51 members shows all of them, and the 51st can be removed.
6. A deleted tenant can be found and restored by clicking.
7. A `read_only` token sees every page and no button; every form still
   answers 403.
8. English and Japanese for everything new.
9. A tenant without a subscription shows no link that answers 404.

## 7. Risks

| Risk | Answer |
|---|---|
| The listener also catches something that is not navigation | Only links are affected; the test covers every page, and the audit viewer's two are changed first |
| Full page loads are slower | The bundle comes from the browser's cache. Measure one page change before and after, and report it. |
| Slugs sorted by bytes put capitals first | Accepted; the key and the order must be the same comparison |
| Rows added while someone pages | They appear after a reload; none is shown twice |
