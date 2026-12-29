# RFC 131 — Mockup adoption strategy

**Status on 2026-12-29.** Accepted. **R0, R2a, R2b, R4 (audit slices 1 and 2) and R5 have shipped** (v0.82.0 to v0.106.0). **Open:** slices 3 to 6 of §0 (safety, alerts, cost, config) and R3, the shared page frame.

**Status until then.** Accepted — approved by the owner 2026-09-05. R0's spike is the
first work item.
**Tier.** P1 · Category B — a strategy RFC. It decides *how* adoption happens
and spawns the implementation RFCs; it is not itself a unit of work.
**Size.** Large (programme). Individual slices are Medium at most.
**Tracks.** Owner decision 2026-09-03: adopt the GUI mockup
(`cesauth-mockup` v0.14.0). Closes the longest-standing open decision from the
v0.81.0 architect review.
**Touches.** `crates/frontend/`, `crates/backend/src/routes/` (shell and
template call sites), `e2e/` (new), `docs/src/`.
**Depends on.** RFC 130 — the build pipeline and toolchain pin must be
verified before the frontend's contents are rewritten.
**Target release.** Programme; first slice no earlier than 0.81.3.

## 0. Slices added 2026-10-30 — the operator console's six disconnected read surfaces

**Added after the owner approved [RFC 161](./161-six-operator-pages-promise-data-and-render-none.md)
§9 on 2026-10-30.** RFC 161's re-review found that §1's *"collapse the two
rendering paths production currently runs into one"* is unfinished in a specific,
measured way: `580eeba` replaced six `/admin/console/*` handler bodies with a
bare shell, and **6 of 10 `cesauth-core` admin services and 9 of 12
`cesauth-frontend` admin views have had no caller since**. Both halves exist and
are tested; only the call between them was removed.

**These are slices of this RFC, not a parallel track.** Order, by what an
operator loses without it:

| # | Surface | Core service, uncalled | View, uncalled | Action route, already live |
|---|---|---|---|---|
| 1 | **audit browser + export** | `search_audit` | `audit_page` (546 lines) | `POST …/audit/export` (CSRF hardened by RFC 141 C1-141, no form renders it) |
| 2 | chain status | — | `audit_chain_status_page` | `POST …/audit/chain/verify` |
| 3 | safety | `build_safety_report` | `safety_page` | `POST …/safety/:bucket/verify` |
| 4 | alerts | `generate_alerts` | `alerts_page` | — |
| 5 | cost | `build_cost_dashboard`, `build_cost_trend` | `cost_page` | — |
| 6 | config | — | `config_page` | `POST …/config/:bucket/{preview,apply}` |

(`build_overview` and `operations_page` are the same condition on
`/admin/console` and `/admin/console/operations`, which RFC 161 §1 did not count
because their copy differs; they belong to slice 5 and 2's cycles respectively.)

**Owner's chosen path: finish the CSR migration** — build each component plus the
JSON endpoint it needs. The six have **no JSON endpoint at all**, and
`overview`/`operations`/`tokens` JSON serve only a CSRF token, so each slice adds
a route surface and is therefore a **minor**. Re-pointing the handlers at the
existing server views was the alternative and was declined: it would re-create
the two rendering paths this RFC exists to collapse.

**Slice 1 also carries RFC 161 §6.3's two dropped controls** —
`ensure_role_allows(AdminAction::ViewConsole)` on each page, and the
`AdminConsoleViewed` audit write, which currently has no emitter anywhere in the
workspace. They are not a later cleanup: a restored page without them ships a
surface weaker than the one it replaces.

**The operator *tenancy* console has the same shape, found 2026-10-30 reviewing
RFC 162 and not yet scoped.** `/admin/tenancy/tenants/:tid` is titled
*"テナント詳細"* — tenant **detail** — and renders a heading, a back-link, four
action links and the CSRF token in an `sr-only` paragraph, with **no tenant
field on it**; its `detail.json` serves `{"csrf_token": …}` and nothing else.
RFC 161 §4 excluded the `/admin/tenancy/*` half and did not re-derive it. Before
a slice is written for it, **count it the way RFC 161 §6.2 counted the console**
— three greps per surface — rather than assuming it is the same six-page story.

**Not gated on [RFC 166](../accepted/166-reachability-stops-at-the-crate-boundary.md)**,
which would have caught this and is proposed separately. Each slice's own
acceptance is that its service and its view acquire a production caller, which
is checkable per slice without the gate existing.

## 1. Summary

Adopt the mockup's presentation layer — components, view-model contracts,
shells, i18n and its accessibility harness — onto cesauth's existing data
wiring. Collapse the two rendering paths production currently runs into one.
Bring no mock data across at any point.

The owner's stated goal is the acceptance test for this RFC: **"finally clean,
safe and secure, robust and sophisticated design."** §3 turns that into
checkable properties.

## 2. What this is, precisely

**A merge, not a port.** Established by inspection of the v0.14.0 tarball:

| Fact | Evidence |
|---|---|
| Mockup screens carry **no** `ssr`/`hydrate` gating | zero `cfg(feature` in `mockup-workbench/src/routes/` |
| `cesauth-ui` components/view-models carry one feature gate, and it is `mockup-workbench` | not a rendering-mode gate |
| Mockup screens perform **no data fetching at all** | no `gloo`, `Resource`, `LocalResource`, or `fetch` anywhere in `routes/` |
| Production screens **do** have the data layer | RFC 127 R3 converted 18 `LocalResource` fetch sites in `crates/frontend/src/pages/` |
| Screens are not extracted | `crates/ui/src/screens/mod.rs` is 6 lines — the declared boundary, empty |
| Split | `cesauth-ui` 3,489 LOC · `mockup-workbench` 9,162 LOC |

So the mockup supplies **presentation**; cesauth already supplies **data**.
The work is pairing them screen by screen — not moving 9,162 lines.

The earlier concern that `cesauth-ui` lacks a `csr` feature is **resolved**:
its ssr/hydrate feature set is an artifact of the Axum preview harness, not a
property of the components. Adding a `csr` feature is plumbing.

### 2.1 What adoption covers — and what it cannot

The mockup's screen set is a **superset** of production's route surface.
Production registers no routes for four of its screen groups:

| Mockup screens | Production routes today |
|---|---|
| TA-OIDC-01/02/03 — OIDC client management | none |
| TA-ROLES / TA-ROLES-D — roles catalogue | none (role *assignment* routes exist; a catalogue does not) |
| ME-APPS — connected applications | none |
| SO-INV — investigate hub | none |

Those are **new features**, not presentation swaps: each needs backend routes
and `.json` endpoints that do not exist. §4 and §6 put both out of scope, so
they are **not part of this programme**. Each earns its own RFC, and each
carries the owner's §4 caveat that our own UI/UX judgement governs rather than
the mockup's product decisions.

**This determines versioning.** A slice that re-skins a screen production
already serves changes no route, no contract, and no observable surface — a
**patch**. A slice that introduces a screen production has no route for adds
HTTP route surface, which is the first item in ROADMAP's minor-bump rubric — a
**minor**. Because this programme contains only the former, it ships as
`0.81.x` patches. The screens above, when their own RFCs are written, are
`0.82.0` work.

## 3. The goal, as checkable properties

**Clean.**
- **One rendering path per surface, chosen deliberately.** Production runs two
  today, accidentally: the Leptos CSR
  shells *and* the `format!` template layer, which RFC 115 Phase C reported
  removed but which is still live — `routes/magic_link/verify.rs:35` calls
  `magic_link_sent_page_for`; `backend/src/flash.rs` uses
  `templates::FlashView`. Adoption collapses this.
- No orphaned modules. `crates/frontend/src/render_context.rs` (74 lines) has
  no `mod` declaration anywhere and contains a test that has never run.
- Nothing imported that is not used. The mockup's `DevPanel`, `mock/`,
  `ScenarioSwitcher` and workbench harness do **not** cross.

**Safe and secure.**
- **Mock data never enters the production codebase.** Not transitionally, not
  behind a feature flag, not "to be cleaned up later."
- Every screen arrives already wired to a real data source.
- The security properties the mockup encodes are preserved: explicit scope on
  every role assignment, audit notices on privileged mutations, typed-phrase
  confirmation on destructive actions, one-time reveal for secrets.

**Robust.**
- The mockup's Playwright harness comes across — 7 specs including Axe
  WCAG 2 AA, focus-trap, mobile layout and hydration smoke. cesauth has **no
  browser-level verification of any kind**; this closes that gap and answers a
  separate open decision.

**Sophisticated.**
- "Less is more" progressive disclosure (mockup RFCs 038/039, and the
  project's own UI/UX rule) — immature users see essentials; detail is opt-in.
- Our own UI/UX judgement governs. The mockup is a vocabulary and a set of
  contracts, not a product specification to be accepted whole.

## 4. Non-goals

- Adopting the mockup's *product* decisions unexamined. The four stub sidebar
  areas (Branding, Federation, Webhooks, API tokens) are **not** imported as
  dead navigation; if wanted, each earns its own RFC.
- Leptos 0.9.x migration.
- Changing any backend route, wire format, schema, DO payload, or cookie.
- Re-deciding the rendering mode as part of this RFC — see §5 R0.
- RFC 130's pipeline work. This depends on it; it does not repeat it.

## 5. Proposed design

**R0 — ~~Decide the rendering mode~~ SUPERSEDED by RFC 132.**

R0 asked which global rendering mode to adopt. RFC 132 establishes that there
is no global answer: mode is **derived per surface** from whether the user can
route around a failure, whether the surface is pre-authentication, whether it
needs client interactivity, and whether it is machine-facing. See RFC 132 §5
for the rule and §5.1 for the classification of all 188 routes.

R3 therefore inherits an assignment rather than a preference, and the
SSR+hydrate spike is not required for this programme to proceed — RFC 132 §7.

*Why this was superseded rather than answered: posing the question globally is
what produced the state RFC 132 §3 documents. RFC 115 chose per screen and a
split emerged instead of being decided.*

**R1 — Land the pipeline first.** RFC 130 must be complete: `trunk build
--release` working, artifact naming resolved, toolchain pinned. Rewriting the
frontend's contents on an unverified build pipeline would confound two sets of
failures.

**R2 — Import the foundation.** `cesauth-ui`'s primitives, shells, view-models,
i18n and icons. Rename to avoid the `cesauth-ui` collision (RFC 126's drift
rule now treats that name as stale; the crate it names was renamed by RFC 114).
Reconcile the Leptos pins **after** RFC 130's M2 reports, not before —
`DEPENDENCIES.md` records `=0.8.19` as *"unverified for production"* and M2 is
the first thing that will actually verify it.

**R2 splits, 2026-09-09.** Measuring the foundation before writing its handoff
found a locale mechanism inside it that collides with RFC 132. Coupling map
(`grep -rlE 'crate::i18n|use_locale|LocaleContext'` over each directory of
`crates/ui/src/` at mockup `df3d9d0`, v0.14.0):

| Area | Files using i18n | LOC |
|---|---|---|
| `view_models` | **0** / 7 | 651 |
| `icons` | **0** / 1 | 136 |
| `components/primitives` | 2 / 19 | 747 |
| `components/nav` | 1 / 3 | 101 |
| `components/domain` | 3 / 5 | 262 |
| `components/shells` | 4 / 5 | 341 |

- **R2a — the mechanism-free foundation.** `view_models`, `icons`, and the 17
  i18n-free primitives. No architectural question; lands as dormant modules
  that R3 wires up.
- **R2b — the locale mechanism and the components that depend on it.** The
  remaining 10 files, plus a catalog merge, plus a design decision.

**Why R2b is not clerical.** cesauth already has one catalog —
`cesauth_core::i18n`, `Locale { Ja, En }`, `MessageKey` with **175** variants,
resolved *per request* by `parse_accept_language` and a plain
`lookup(MessageKey, Locale)`. The mockup has a **second**: its own `Locale`,
its own key enum with **263** variants, and a *Leptos-reactive*
`LocaleContext` / `use_locale()` hook. Importing it as-is creates exactly the
duplication ADR-013 rejected when it declined a separate `cesauth-i18n` crate,
and exactly the two-libraries drift §3 of this RFC condemns.

Worse, the two mechanisms disagree with RFC 132: `components/shells/auth_shell.rs`
is a **pre-authentication** shell calling `t`, and RFC 132 classifies pre-auth
`server` — where no Leptos reactive context exists. So R2b cannot be settled
without RFC 132 §13 q1, which the owner deferred on 2026-09-09.

**R2b is therefore deferred with q1, not separately delayed.** R2a and R5 do
not depend on either.

**Correction, 2026-11-07: q1 was answered 2026-09-24 and this paragraph was
never updated.** RFC 132 §13 q1 reads **ANSWERED** — the owner took the
architect's full recommendation, and that RFC states *"R3 is no longer
blocked."* Its answer also supplies what R2b was waiting for: pre-authentication
surfaces are **server-rendered**, so a Leptos-reactive `LocaleContext` cannot be
the mechanism for `auth_shell.rs`, which is the conflict this paragraph could
not resolve. **R2b has stood recorded as blocked for six weeks against a closed
question**, and on 2026-11-07 the architect cited this stale line to the owner
as live evidence that R3 had an unanswered two-month-old dependency.

**What actually remains in R2b is not an owner decision**: the catalog merge —
`cesauth_core::i18n`'s **175** `MessageKey` variants against the mockup's
**263** — plus whether the extra keys extend the core catalog or are dropped
with the components that use them. That is a scoping proposal the architect
owes, and it is queued as one.

**Correction, 2026-11-07, writing RFC 180's handoff: the "175" above was
already stale — core had 171.** Re-counted directly from
`crates/core/src/i18n/mod.rs`'s `MessageKey` enum rather than trusted from
this paragraph's own earlier count; not re-derived here why it drifted,
only that it had. Left standing above as the number this RFC actually
worked from at the time, per this file's own correction convention.

**R2b shipped, RFC 180, 2026-11-07.** All ten files landed under
`crates/frontend/src/components/{shells,nav,domain}/`, dormant (R3 still
wires them to routes). The mockup's locale mechanism (`Msg`, `Locale`,
`LocaleContext`, `use_locale()`, `LocaleToggle`) was deleted, not
imported, per this section's own direction — every file resolves
strings through `cesauth_core::i18n::lookup` via a plain `locale:
Locale` prop (or, for `OperatorShell`, a hardcoded JA-only lookup per
ADR-013/RFC 034). The "catalog merge" was 47 distinct keys, not 263: 6
mapped onto existing `MessageKey` variants, 41 added, 0 dropped,
0 unresolved — see RFC 180's implementation report for the full table.
**`permission_denied.rs` and `suspended_notice.rs` — R2a's two
exclusions, `crates/frontend/src/components/primitives/` — are excluded
no longer**; both now live in `primitives/` alongside the 17 R2a
imported in 0.82.0.

**Found at the same time, and not previously recorded anywhere: R2a imported no
CSS.** Its 0.82.0 changelog entry names only *"a future RFC wires them to real
data"* as outstanding, so the presentation half went unrecorded. The 17
primitives in `crates/frontend/src/components/primitives/` carry **52 distinct
`class=` attributes** and **the repository contains no `.css` file at all** —
every existing rule is the 209-line `BASE_CSS` string in
`templates/chrome.rs`, which serves the server-rendered templates only.
`rfcs/done/135-wasm-under-csp.md` §4's *"presentation wiring is RFC 131 R3's"*,
repeated twice by the architect in RFC 178, has therefore been describing **a
missing CSS import as unstarted design work**. R3 does not own it; R2a left it
behind.

**R3 — Pair screens with data, one at a time.** For each screen: take the
mockup's presentation, wire it to the production fetch logic that already
exists in `crates/frontend/src/pages/`, delete the corresponding `format!`
template, and land it. One screen per reviewable unit where practical.

**Mock fixtures are never committed, at any intermediate step.** Because
mockup screens take props from mock data, wiring must happen *as* the screen
moves, not after. A mechanical move followed by cleanup would put fake
credentials in the tree, however briefly.

**R4 — Collapse to one path per surface class**, per RFC 132 §5.1 — not to one
path overall. `render_context.rs` (74 orphaned lines) is deleted outright. The
`format!` templates serving the **pre-authentication** surfaces are **kept**:
RFC 132 classifies those `server`, and they are the reason a user without
JavaScript can still authenticate. What gets deleted is every *duplicate* — a
screen rendered two ways — which is the accidental condition this programme
exists to end.

One conformance gap falls out of RFC 132 and belongs to this step: `/` and
`/login` render through `leptos_html_shell` and must render server-side.

**R5 — Adopt the e2e harness.** Bring `e2e/` across and gate it in CI. Do this
early rather than last: it is the only check that would catch a screen that
compiles, is served, and does not work.

**R5b–e landed 2026-09-12** (after RFC 135 fixed the mount): `e2e/`, 20
Playwright tests over `/` and `/login` — the entire unauthenticated surface —
covering mount, axe wcag2a/2aa, duplicate ids, keyboard order, 375 px layout,
and the absence of workbench-only markup. Non-blocking in CI for one release;
flipping it to blocking is an acceptance criterion of 0.84.0.

**R5f landed 2026-09-16** (`d018730`), closing that window. The workflow says
blocking as of 0.84.0, every live statement that called the suite non-blocking
is corrected, and the fires pair was demonstrated the way the criterion asks:
breaking the page's mount target — RFC 135's real outage — turns the gate red
(19 of 20 failing at `waitForFunction` on `#root`), and restoring it returns 20
passed. **One half is the owner's and is still outstanding:** blocking is a
branch-protection required status check, which nothing in the repository can
set. Until they add `browser-tests` to it, the suite is ready to be required and
is not blocking in fact.

Three facts recorded so they are not rediscovered:

- **`focus-trap` could not be adapted and its successor has a date.** The
  mockup's spec drives modal dialogs on authenticated admin screens via
  `[data-testid]`; cesauth's public pages have zero of each. It was replaced by
  a `focus-order` spec, which keeps the portable property. The real focus-trap
  spec arrives with the first wired dialog — and the component already exists,
  dormant, as `crates/frontend/src/components/primitives/dialog.rs` from the
  R2a import. **R3 wiring it is the trigger.**
- **Pixel-baseline screenshots were rejected, not deferred.** Playwright
  *creates* a missing baseline and passes, so a screenshot gate cannot fail on
  its first run — it cannot produce the fires/does-not-fire pair this project
  requires. Layout properties (no sideways scroll at 375 px; controls inside the
  viewport; controls exist at all) replaced it. Screenshots become worth having
  against a styled page, i.e. after R3.
- **Axe reports zero violations on a page with no CSS**, so contrast,
  focus-visible styling and target size are untested by construction rather than
  passing. The meaningful accessibility result is the one after R3.

**R5's M2 gate ran on 2026-09-12 and found outcome 2: the application does not
mount.** The browser refuses to compile the WASM bundle because the CSP grants
neither `'wasm-unsafe-eval'` nor `'unsafe-eval'` — a policy ADR-007 wrote for a
server-rendered application two months before RFC 115 built a WASM frontend
under it. Ten `curl` assertions in `runtime-smoke-check.sh` rate that blank page
as healthy. **RFC 135** owns the fix; **R5b–e are blocked on it**, because a
suite landed against today's behaviour would encode the outage as expected.

Two further facts M2 established, recorded here so they are not rediscovered:

- **The app mounts with `mount_to_body`, not into `#root`** (`lib.rs:196`), so
  the shell's *"Leptos mounts into this div"* and `lib.rs:186-190` are both
  false. RFC 135 mounts into `#root`, making the R5 assertion true rather than
  weakening it.
- **The CSR app has no styling path.** With CSP removed in-browser the login
  page rendered fully — and completely unstyled. No stylesheet exists in
  Trunk's template or in `dist/assets/`; the `design_tokens.rs` CSS strings are
  consumed only by the three server-rendered frames (`admin/frame.rs`,
  `tenancy_console/frame.rs`, `tenant_admin/frame.rs`). The Leptos `App` never
  injects them. That is **R3's** presentation wiring, not a CSP artifact.

## 6. Data model / API impact

None. The `.json` endpoints documented in RFC 125's C1 are the contract
between presentation and data, and they do not change. If a screen needs data
no endpoint provides, that is a finding to report — not a licence to add a
route inside this programme.

## 7. Testing strategy

1. Full gate set green at every slice.
2. **No mock-data markers in the tree**, asserted mechanically and gated in CI:
   `grep -rn 'doNotUse\|example\.test' crates/` returns nothing outside tests.
   This is the enforcement that replaces the workbench's safety tests, which
   stay in the mockup repository where they belong.
3. Playwright suite green once R5 lands.
4. Per screen: the route renders, fetches its data, and the a11y spec passes.
5. When R4 completes: no `format!` template call site remains in
   `crates/backend/`, asserted by grep.

## 8. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Mock fixtures land transitionally | Fake credentials in production source | §5 R3 forbids the intermediate state; §7.2 gates it in CI |
| Two rendering paths persist indefinitely | The exact confusion this RFC exists to remove | R4 is an acceptance criterion, not an aspiration; each slice deletes its template |
| The mockup's product decisions get adopted by default | UI we did not choose | §4 non-goal; stub areas explicitly excluded |
| Programme stalls half-migrated | Worst of both — two paths, two vocabularies | Slice by screen so every landing is independently valuable; if it stalls, what shipped still works |
| Screen needs data no endpoint provides | Scope creep into backend routes | §6 — report it, do not add routes here |
| Leptos pin reconciled before verification | Repeats the v0.80.2 mistake | R2 waits for RFC 130's M2 |

## 9. Acceptance criteria

1. Rendering mode decided and recorded (R0).
2. Foundation imported under a non-colliding name; drift-scan clean.
3. Every screen paired with real data; no mock fixture ever committed.
4. `format!` template layer and `render_context.rs` deleted; **one** rendering
   path remains, asserted by grep.
5. Playwright suite in CI, blocking, demonstrated to fire.
6. No `doNotUse` / `example.test` markers outside tests, gated.
7. Full gate set green.
8. Stub sidebar areas absent unless separately authorised.

## 10. Open questions

1. **R0's answer** — resolved by the spike in §5 R0, not by argument. The
   question changed once it emerged that the authentication path is
   server-rendered today and works without JavaScript.
2. **Screen-by-screen or shell-first?** Landing the four shells early gives
   every subsequent screen a consistent frame, at the cost of a period where
   shells and old templates interleave. My leaning is shells first, but it
   depends on how cleanly the shells sit over existing routes.
3. ~~**What happens to the mockup repository afterwards?**~~ **Ruled by the
   architect 2026-09-09: freeze, do not archive — yet.** At R2a the mockup
   repository becomes a **read-only reference**, pinned at the commit the
   import is taken from: `df3d9d0`, v0.14.0. Record that hash in the handoff
   and in `DEPENDENCIES.md`, so any later question of "what did we import?"
   has one answer. No further commits to it, and no fixes made there instead
   of here.

   Not archived, because R3 still needs to read its screens — the preview
   harness has work left to do. Revisit archiving when R3 completes and
   nothing in cesauth needs to consult it; keeping a live second component
   library past that point is the drift this RFC exists to end.
4. ~~**Does the operator console's JA-only rule (ADR-013) survive?**~~
   **Resolved 2026-09-09 — yes, Japanese.** ADR-013 had said the console was
   "English by design"; 29 files under `crates/backend/src/routes/admin/`
   contradicted it, every page title included. The owner ruled on the drift
   rather than against it and ADR-013 is amended accordingly. The mockup's own
   rule (its RFC 034) is therefore inherited **deliberately**, not silently.

## R3's prerequisite, answered: the passkey affordance (2026-09-24)

RFC 132 §13 q1 was deferred by the owner on 2026-09-09 and **decided on
2026-09-24**: the architect's full recommendation
(`.git-exclude/reviewed/132-q1-passkey-affordance-recommendation.md` §3), with
conditional mediation **in scope for R3**. R3 owns `/` and `/login`, so this is
now part of its specification.

**What R3 builds.**

1. **The email form is server-rendered** on `/` and `/login`. It is already a
   plain `<form method="POST" action="/magic-link/request">` whose response page
   is already a server-rendered template (`templates/login.rs`), so the missing
   piece is markup, not a mechanism. Without JavaScript the full email-code
   sign-in works.
2. **Passkeys are offered through conditional mediation** —
   `navigator.credentials.get({ mediation: "conditional" })` with
   `autocomplete="username webauthn"` on the email field — so the passkey
   appears in the field's own autofill. Nothing appears late, nothing needs
   reserved space, and a control that cannot work is never drawn: the browser
   offers a passkey only if one exists for this origin.
3. **An explicit button remains as the fallback** for browsers without
   conditional mediation, shown whenever `PublicKeyCredential` exists — **not**
   gated on a platform authenticator, which would hide passkey sign-in from
   users with a security key or a passkey on another device.
   `isUserVerifyingPlatformAuthenticatorAvailable()` decides prominence and
   wording only, never existence, and never gates rendering on an unresolved
   promise.
4. **The server renders email-first.** It cannot know whether this browser has a
   passkey, so it must not declare one primary and have script demote it. The
   enhancement promotes the passkey once it knows.
5. **The `<noscript>` block on these two routes is replaced.** The shell's
   generic "This application requires JavaScript and WebAssembly" is accurate
   today and becomes **false** the moment the form is server-rendered. It must
   say that passkey sign-in needs JavaScript and that the form above does not
   (RFC 132 §13.3's policy, applied where it bites first).
6. **The user-facing documentation states which sign-in methods work without
   JavaScript.**

**What this makes verifiable.** A server-rendered form is the first thing on
these routes that the browser suite can assert **with JavaScript disabled** — a
strictly stronger test than today's "does it mount".

## R3 scope addition: six of nine mockup view models are unused (2026-10-25)

Found while reviewing RFC 143 cycle 1, and homed here because R3 owns mockup
adoption.

```
for n in $(grep -rhn 'pub struct [A-Za-z]*View\b' crates/frontend/src/view_models/ \
           | sed 's/.*pub struct \([A-Za-z]*View\).*/\1/' | sort -u); do
  printf '%-24s %s\n' "$n" "$(grep -rn "\b$n\b" crates/ | wc -l)"
done
```

**Six occur exactly once in `crates/` — their own definition:**
`InvitationAcceptView`, `MagicLinkRequestView`, `MagicLinkVerifyView`,
`SignInView`, `TerminalErrorView`, `TotpVerifyView`. Three of the nine are used,
so the pattern is live and these are the exceptions — the same shape as RFC 141
§13's six unregistered `page_json` handlers, and the same class: a reader cannot
tell a declared-but-unadopted view model from an adopted one.

`TotpVerifyView` is worth one note beyond the count. It carries
`TotpMode::{Totp, Recovery}` and a `recovery_form` contract, i.e. the mockup put
recovery on the verify screen **as a mode switch on one screen**. RFC 143 §9.2
found the shipped CSR page had instead made it a link to a POST-only route that
returned 404, while the server template had it inline as a second form. The
mockup's intent and the template agree; only the deleted CSR page disagreed.
RFC 143 removed that page, so the shipped behaviour now matches this view model's
intent without having adopted the view model.

**R3 resolves each of the six the same way RFC 141 §13 resolves its handlers:
adopt it against a real screen, or delete it.** A view model that no screen
builds is a design document in a `.rs` file, and it will read as a contract to
whoever finds it next.
