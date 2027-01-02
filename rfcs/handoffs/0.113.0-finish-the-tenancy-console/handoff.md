# 0.113.0 handoff: finish the tenancy console

**Governing RFC.** [RFC 189](../../accepted/189-finish-the-tenancy-console.md).
Accepted on 2026-12-30, so work can start. Its §3 is decided; a question about
it goes to the architect.
**Level.** Minor. **No migration.** **Baseline.** Tag `0.112.0`.

**Order: A, B, C, D, E.** One commit series per slice, pushed when its CI is
green. **Report after A and wait for its review**: it touches every page of
the browser app. Then B and C, then D and E.

If something here does not reproduce, that is a finding: stop and report it.

---

## A. Links work (RFC §3.1)

1. In `crates/frontend/src/app.rs`, before the `Router` is mounted, add one
   `click` listener on **`document`**: if the target is inside `a[href]`,
   call `stop_propagation()`. Not `prevent_default()`.
   *Why it works:* `leptos_router` listens on `window` in the bubble phase
   (`location/mod.rs`, `handle_anchor_click`), so the event never gets there.
   Checked in Chromium with the current bundle.
2. **First** turn "Newer" and "Older" in `pages/operator/audit.rs` into
   `<button type="button">`. As links to `#` they would change the address.
   Look for other `href="#"`.
3. Correct the comments in `app.rs` ("the router takes over all subsequent
   navigation") and in `forms/tenant_create.rs` ("the client router never
   sees this path").
4. New `e2e/specs/links.spec.ts`. For each browser-app page:
   - answer the page's address with the real HTML shell and its `.json`
     with a stub (`page.route`), so that no sign-in is needed;
   - collect every visible `a[href]` of this site from the page; click each
     one in a fresh page;
   - pass if the browser sent a **document request** for exactly that
     address.
   - Take the pages from `app.rs`, and fail if a route there has no stub.
     Fail if a page that has links shows none: a wrong stub shows only an
     error text and would pass.
5. Correct the note in `e2e/specs/support.ts` that console pages cannot be
   tested without a sign-in.

**Shown failing:** without the listener, the test names at least these:
`tenants/new` (from two pages); `status`, `subscription/plan`,
`subscription/history`, `memberships/new` of a tenant; a user's
`role_assignments` and an organization in the tenant area.

**Report:** time from click to content for one page change, before and
after, with a warm cache.

---

## B. Pages and forms say what is true (RFC §3.2, 3.3, 3.9, 3.10)

1. **One helper for "look it up"**, used by both consoles:
   `Ok(Some(x))` gives `x`, `Ok(None)` gives 404, `Err(e)` logs the cause and
   gives 500. Replace every read that hides an error. Find them with

   ```sh
   grep -rnE '(\.await[^;]*(unwrap_or_default\(\)|unwrap_or\(0\)|\.ok\(\)\.flatten\(\)))|_ +=> return Response::error\("(not found|no subscription)' \
     crates/backend/src/routes/admin/tenancy_console crates/backend/src/routes/admin/tenant_admin | grep -v req.text
   ```

   67 lines at the baseline. The search is not complete, for example where a
   call spans several lines; read the files. `role_labels` in
   `tenancy_console/role_assignments.rs` skips failed reads as well. Writes
   to history and audit with `.await.ok()` are not part of this.
2. **Limits.** `unwrap_or(0)` after `count_organizations` / `count_groups`
   becomes 500, as in `api_v1/groups.rs:48`. `tenant_admin/forms/group_create.rs`
   gets the `max_groups` check that the operator form has.
3. **`require_view`** beside `require_manage` in `forms/common.rs`, with
   `AdminAction::ViewTenancy`. Use it in every `GET` that returns tenancy
   data: `/admin/tenancy.json`, `tenants.json`, `detail.json`, the
   organization page, a user's roles, the subscription history, and the new
   routes of C and E.
4. **Remove** `POST …/tenants/:id/suspend` and `/restore`: handlers, routes,
   the two address builders in `core::routes`, `suspend_tenant` and
   `restore_tenant` with their test if nothing else uses them, both rows and
   the paragraph in `route-contracts.md`. In `ROADMAP.md` (RFC 152 row) the
   twenty routes become eighteen; check the RFC's own count too.
5. **Texts.** Compare every sentence in `frontend/src/tenancy_console/forms/`
   with the code. Known to be false or to be removed:

   | Form | Says | True |
   |---|---|---|
   | subscription status → expired | limits fall away | The status is only recorded. The limits stay. |
   | subscription status → cancelled | the period "continues to be honored" | The same |
   | add member | adding twice changes nothing | The form reports that the user is already a member |
   | new organization, new group | "returns 409" | The form says so and creates nothing |
   | new organization, new group | add members through `POST …` | On the page of the organization or group |
   | new group in an organization | slug unique in the tenant | Unique within the organization. Directly under a tenant: among its direct groups |

   New texts go into the catalogue in both languages, shown the way
   `status_warning` does it. Lower the ceilings in `drift-scan.sh`.
6. **Tenant area.** Remove the links to `/admin/tenancy` from
   `pages/tenant_admin/overview.rs` (`AdminError`) and `subscription.rs`.
   `AdminError` says "Access denied" only for 401 and 403.

**Tests.** The helper: three cases. Limits: a failed count creates nothing;
the new group check at the limit and one below. For `ViewTenancy`: every role
has it, so a request cannot show the difference. Refuse it to one role in
`role_allows` for the planted failure, and show 403 on each route.

---

## C. Tenant page and lists (RFC §3.4, 3.5, 3.8)

**Addresses.** All `GET`, all `require_view`, all `no-store`.

| Address | Answer |
|---|---|
| `/admin/tenancy/tenants.json?after=` | `{items: Tenant[], next}`, deleted ones included |
| `…/tenants/:tid/detail.json` | `{tenant, home_users, subscription, can_manage}` |
| `…/tenants/:tid/organizations.json?after=` | `{items: Organization[], next}`, deleted ones included |
| `…/tenants/:tid/groups.json?after=` | `{items: Group[], next}`, only those directly under the tenant |
| `…/tenants/:tid/members.json?after=` | `{items: TenantMembership[], next}` |

`subscription` is `null` or the `Subscription` with `plan: {slug,
display_name}`. Dates are numbers; words belong to the page. An unknown
tenant is 404 on all of them. `home_users` is `quota::count_users`.

1. **Ports.** New methods for one page of rows, for example
   `page_for_tenant(tenant_id, after, limit)`, in both adapters:
   `WHERE … AND slug > ?after ORDER BY slug LIMIT ?`. Ask for 51, return 50;
   `next` is the key of the last row returned, or `null`. One pure function
   in `core` cuts the page. Leave the existing `list_*` methods to `/api/v1`
   and the tenant area.
2. **One loading helper** for the console's pages with the results `ok`,
   `not found`, `signed out` (401), `failed` (all else, also JSON that does
   not fit).
3. **One list component**: rows, "Show more", empty, failed. If "Show more"
   fails, the rows stay and the message stands below them.
4. **The page** as in the table of RFC §3.5. Build addresses with
   `core::routes::tenancy_console`, never with `format!`.
5. **Status words** (RFC §3.8): the mappings live in `core`'s `i18n`, without
   a `_` arm. Move `tenant_status_key` there.
6. **`TenantDeleteWarning` and `OrganizationDeleteWarning`** say that the list
   no longer links to the tenant or organization. In the operator console
   that becomes false. The organization text is also used in the tenant
   area, where it stays true: separate the two.
7. Delete `tenancy_console/tenants.rs` and `tenant_detail.rs` with their
   tests, once nothing uses them.

**G1, before you build the page:** send the table of new texts, English and
Japanese, with one line each on what an operator concludes from it. Quote the
comments of neighbouring keys. Mind these pairs: "no members" and "could not
be loaded"; "no subscription" and "subscription ended"; members and users
whose home is here.

**Tests.** Paging with 0, 50, 51 and 101 rows, in the in-memory adapter and
in SQL (`migrate-test`), with equal results; slugs with capitals. The page:
no subscription, so no plan or history link; without `can_manage`, no
buttons; each list failing alone. The new links in `links.spec.ts`.

---

## D. Overview (RFC §3.7)

1. `TenantRepository::count_by_status`, both adapters, one `GROUP BY`. An
   unknown status is an error. The result has four fields and `total()`.
2. `/admin/tenancy.json`: `{pending, active, suspended, deleted, total,
   can_manage}`. Without `can_manage` the page offers no "Create tenant" and
   says so, like the tenant list. *(`can_manage` added 2027-01-02, after the
   review of slice C: acceptance 7 needs it.)*
3. The page: a table of four rows and the total, or one error message.
4. Delete `tenancy_console/overview.rs` in the frontend and the unused
   functions in the backend's `overview.rs`. Its warning not to delete them
   ends with this slice. Remove unused texts from the catalogue.

**Tests.** The sum with all four statuses present; a failed read shows no
number; the total equals the rows of the list, over several pages.

---

## E. Organizations and groups (RFC §3.6)

| Address | Answer |
|---|---|
| `/admin/tenancy/organizations/:oid` | now the shell of the browser app |
| `…/organizations/:oid/detail.json` | `{organization, tenant: {id, slug}, can_manage}` |
| `…/organizations/:oid/groups.json`, `members.json` | lists as in C |
| `/admin/tenancy/groups/:gid` | shell, new |
| `…/groups/:gid/detail.json` | `{group, tenant: {id, slug}, organization, can_manage}` |
| `…/groups/:gid/members.json` | list as in C |

1. Reuse the parts of C. Every page links back to what contains it.
2. A deleted group answers 404 on its page and in the member forms.
3. `membership_add` and `membership_remove` for a group return to the group's
   page. Creating a group leads there too.
4. The page of a user's roles links to `…/users/:uid/tokens/new`, only for a
   role that may create tokens. Check what `token_mint.rs` asks for.
5. Delete the server-rendered organization page and its test.

**Test for the whole console:** starting at `/admin/tenancy`, following links
reaches every `GET` page under `/admin/tenancy` that `lib.rs` registers.

---

## Documentation, in the same commit as the change

- `docs/src/known-limitations.md`: remove the first row of "Admin pages" with
  A, the second with C and E, and the section when it is empty.
- `docs/src/expert/tenancy.md`, "The tenancy console": what it can do now.
- `docs/src/expert/admin-operations.md`: steps that tell the reader to type
  an address the console now links to.
- `docs/src/expert/route-contracts.md`: every address above.
- Changelog notes: the removed routes and the changed JSON, by name.

## Not in this release

RFC §5. In particular: no creation of subscriptions, no email addresses, no
change to `/api/v1`, no page frame, no other clean-ups.

## Checks

- No `cargo fmt`. No `#[allow]`, no weaker check to get to green.
- **Every new test is shown failing** without its fix.
- Locally: what the change touches, both scripts, the planted failures, and
  `links.spec.ts`. Follow "Using the local machine" in
  `docs/src/expert/contributing.md`. CI is the full run; name the commit.
- For an open page, look at it: click through the console once with a
  `super` and once with a `read_only` token, in both languages, and say what
  you saw.

## Report

- `.git-exclude/review-request/0.113.0a-report.md` after slice A
- `.git-exclude/review-request/0.113.0b-report.md` after B and C
- `.git-exclude/review-request/0.113.0c-report.md` after D and E
- Logs in `.git-exclude/review-request/0.113.0-evidence/`

Say what changed, what differs from this handoff and why, and what you did
not check. If a slice turns out much larger than described, stop and report.
