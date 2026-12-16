# Roadmap

cesauth is in active development. This file tracks what ships today,
what is planned, and what is deliberately out of scope.

Format inspired by [Keep a Changelog](https://keepachangelog.com/) and
the [Semantic Versioning](https://semver.org/) naming for priorities.

---

## Versioning policy

cesauth follows SemVer. The major number stays at `0` while the
public surface continues to evolve. Within `0.x.y`:

**The major-version transition is the owner's to authorize, and it is not
delegated.** The governing statement is in
[`contributing.md` §Cutting a release](../docs/src/expert/contributing.md):
*"Version bumps require explicit owner confirmation; `1.0.0` requires
confirmation **and** sufficient test coverage."* Repeated here, where the
leveling rules live, because a reader working out a version level looks here
first. `1.0` is **undeclared, unscoped and undated** — the architect may
schedule and propose, and may not declare it. Nothing in this repository should
be read as a `1.0` criterion or a commitment to one: the rules below are scoped
to `0.y.z`.

*Correction, 2026-11-14: this paragraph first claimed the rule "existed only in
an untracked workflow document". It did not — `contributing.md` has carried it,
with a second condition this paragraph had omitted. The claim came from a
negative grep whose patterns did not match the wording actually used.*

**The default is a minor** (RFC 181, 2026-11-07). At scheduling time the next
release is `0.x+1.0` and needs no argument. **A patch is a claim that must be
argued in writing, in the dispatch handoff**: *everything here is a fix or
internal-only, and no caller must change anything.* Silence means minor. The
list below is therefore no longer "what earns a minor" — it is **examples of
what cannot be a patch**, and the caller-obligation test is the bar the patch
argument has to clear.

*Why the default is this way round: under-leveling ships a caller-breaking
change under a number promising compatibility — silent, reaching integrators,
and uncorrectable because tags are immutable. Over-leveling spends a digit. At
`0.y.z` SemVer imposes no obligation at all (§4, scoped `x > 0`), so the cheap
error is the one the default should produce. It failed the other way six times
in seven across `0.92.x`, and five times in a row across `0.79.1`–`0.79.6`
while adding seventeen routes. **Scoped to `0.y.z`; this inversion expires at
`1.0`**, where the asymmetry no longer holds.*

- **Cannot be a patch — bump the minor (`0.x → 0.x+1`) — when** a release introduces a new
  HTTP route surface, a new schema migration, a new public type or
  trait in `cesauth-core`, a new permission slug, a new operator-visible
  configuration knob (`wrangler.toml` `[triggers]`, new env var),
  or a renamed/removed URL. Anything an integrator or operator could
  observe by reading the release notes and going "I need to do
  something" earns a minor bump.

  **The catch-all's test is caller obligation, not observable
  difference** (clarified 2026-10-31, after it was misapplied in both
  directions). A bug fix changes behaviour and obliges nobody: v0.89.1
  turned an undocumented `409` into the `400` the published error table
  had always allowed, so no integrator had a documented behaviour to
  lose — correctly a patch. RFC 152 half B is the mirror image: the
  CSRF column already reads `required`, so the *document* does not
  change, but every scripted caller of those 34 `POST` endpoints must
  start sending a token or break — correctly a minor. Ask who must
  change their code, not what changed.
- **A patch (`0.x.y → 0.x.y+1`) may be argued when** the change is
  internal-only: bug fixes that preserve existing behavior, doc
  updates, dependency upgrades that don't shift any visible
  behavior, refactors. Security fixes that preserve wire compatibility
  also count as patch (the v0.15.1 RUSTSEC fix is the canonical
  example — `Cargo.toml` features narrowed, no surface change).

A few historical 0.4.x releases (notably 0.6.0 through 0.11.0 and
0.13.0-0.15.0, 0.16.0-0.17.0) by this rubric should arguably have
been minor bumps rather than patches. We accept that as historical
debt rather than rewriting bundles already shipped — those releases
are immutable artifacts. Going forward (from 0.18.0 onward) the rule
above is the policy.

A future `1.0` will be cut when the public surface settles. There
is no fixed timeline; the bar is "what shipped is what we want"
across the OIDC, tenancy, and operator surfaces.

---

## Shipped

The following subsystems are implemented end-to-end and covered by
host tests.  Each row links to the canonical CHANGELOG entry;
full narrative is in the [archive](docs/changelog-archive/README.md).

> **Full shipped narrative** for v0.31.0–v0.52.1 is in
> [`docs/changelog-archive/ROADMAP-shipped-0.31-to-0.52.md`](docs/changelog-archive/ROADMAP-shipped-0.31-to-0.52.md).
>
> **The "Next minor releases" table's shipped/done/decided rows and prose
> release log, v0.53.0–v0.110.0, are in**
> [`docs/changelog-archive/ROADMAP-shipped-0.53-to-0.110.md`](docs/changelog-archive/ROADMAP-shipped-0.53-to-0.110.md)
> (0.111.0 split). Items still live at the time of the split were left in
> the table/log below rather than archived.

| Area | Shipped at | CHANGELOG |
|---|---|---|
| Five-crate workspace + ports/adapters | v0.1.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| D1 schema, DOs, OIDC core, WebAuthn, Magic Link | v0.1.0–v0.3.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Tenancy data model + admin console | v0.6.0–v0.15.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Anonymous trial promotion (ADR-004) | v0.16.0–v0.18.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Data migration tooling (ADR-005) | v0.19.0–v0.22.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| HTTP security headers (ADR-007) | v0.23.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Security track: CSRF audit + email verification | v0.24.0–v0.25.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| TOTP MFA full track (ADR-009) | v0.26.0–v0.30.0 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| UI/UX iteration: flash, Security Center, next-param | v0.31.0–v0.32.1 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| Audit log hash chain (ADR-010) | v0.32.0–v0.33.0 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| Refresh token reuse hardening (ADR-011) | v0.34.0 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| Session hardening (ADR-012) | v0.35.0 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| i18n infrastructure + migration (ADR-013) | v0.36.0–v0.39.0 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| Session-index drift detection | v0.40.0 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| Multi-key access-token introspection | v0.41.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| RFC 7009 token revocation conformance | v0.42.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Introspection rate limit (ADR-014 §Q2) | v0.43.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Drop `jsonwebtoken` (RUSTSEC-2023-0071) | v0.44.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Bulk session revoke (ADR-012 §Q4) | v0.45.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Refresh-token introspection extensions | v0.46.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| i18n-2 continuation | v0.47.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Audit retention policy (ADR-014 §Q3) | v0.48.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| D1 session-index repair (ADR-012 §Q1.5) | v0.49.0 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Per-client introspection audience (ADR-014 §Q1) | v0.50.0 | [archive](docs/changelog-archive/CHANGELOG-0.50-to-0.59.md) |
| OTP audit fix + introspect aud correctness (RFC 008/009) | v0.50.3 | [CHANGELOG](CHANGELOG.md) |
| MagicLinkMailer port + provider adapters (RFC 010) | v0.51.0 | [CHANGELOG](CHANGELOG.md) |
| WebAuthn typed errors + proptest (RFC 003/004) | v0.51.1 | [CHANGELOG](CHANGELOG.md) |
| `cargo fuzz` for JWT parser (RFC 005) | v0.51.2 | [CHANGELOG](CHANGELOG.md) |
| CSP nonces + RFC lifecycle policy (RFC 006/019) | v0.52.0 | [CHANGELOG](CHANGELOG.md) |
| Doc/repo hygiene + drift-scan (RFC 007/012) | v0.52.1 | [CHANGELOG](CHANGELOG.md) |
| OIDC `id_token` issuance, ADR-008 §Q1-Q11 (RFC 001) | v0.54.0 | [CHANGELOG](CHANGELOG.md) |
| Workers operational readiness + route contracts (RFC 013/025/027) | v0.53.0 | [CHANGELOG](CHANGELOG.md) |
| `/introspect` hot path, rustfmt removal (RFC 026/029) | v0.53.0 | [CHANGELOG](CHANGELOG.md) |
| CHANGELOG/ROADMAP volume, audit request traceability (RFC 015/028) | v0.53.0 | [CHANGELOG](CHANGELOG.md) |
| Admin scope badge, OIDC audience editor, preview-and-apply (RFC 016/017/018) | v0.53.0 | [CHANGELOG](CHANGELOG.md) |
| Admin frame design tokens + Security Center i18n closure (RFC 105/106) | v0.67.0 | [CHANGELOG](CHANGELOG.md) |
| Route-catalog correction + end-user template migration (RFC 108 partial) | v0.68.0 | [CHANGELOG](CHANGELOG.md) |
| Route-catalog completion + admin/console template migration (RFC 108 continued) | v0.69.0 | [CHANGELOG](CHANGELOG.md) |
| RFC 108 closure (tenant_admin + tenancy_console migration + drift-scan rule) | v0.70.0 | [CHANGELOG](CHANGELOG.md) |
| RFC 109 — Audit log viewer UI surface (with scope amendments) | v0.71.0 | [CHANGELOG](CHANGELOG.md) |
| RFC 110 + 113 — Safety controls audit + UI rendering acceptance harness | v0.72.0 | [CHANGELOG](CHANGELOG.md) |
| RFC 107 + 111 — ADR-013 §Q4 closure (plural-aware lookup + UTC ISO-8601 policy) | v0.73.0 | [CHANGELOG](CHANGELOG.md) |
| RFC 110b/c/d/e — Safety controls panel gap-fills (Turnstile/refresh-reuse/TOTP-key/runbook-link); 110a still deferred | v0.74.0 | [CHANGELOG](CHANGELOG.md) |
| Test file modularization — `templates/tests.rs` (2,057 lines) split into 7 per-feature submodules (dev-guideline compliance, no behaviour change) | v0.75.0 | [CHANGELOG](CHANGELOG.md) |
| Test file modularization continued — `service/introspect/tests.rs` (1,519 lines) split into 6 sibling files (low-disruption unwrap-mod-block pattern) | v0.76.0 | [CHANGELOG](CHANGELOG.md) |
| Test file modularization closure — three more splits (`migrate/tests.rs` 1,154 lines, `tenant_admin/tests.rs` 895 lines, `migration_chain.rs` 881 lines) | v0.77.0 | [CHANGELOG](CHANGELOG.md) |
| Test file modularization 100% closure — four more splits (`tenancy/tests.rs` 664, `authz/tests.rs` 606, `totp/tests.rs` 602, `i18n/tests.rs` 530); every host-buildable test file now under 500 ELOC | v0.78.0 | [CHANGELOG](CHANGELOG.md) |

---

## Planned (0.x)

Approximate priority order. Items near the top are closer to being
started.

> **Engineering specs**: as of v0.50.1, items in this section that
> are ready to be implemented have a corresponding RFC under
> [`rfcs/`](../rfcs/). RFCs are the implementation handover spec
> (what to build, how to test it); this ROADMAP tracks the theme;
> ADRs in `docs/src/expert/adr/` track the design decisions.

### Next minor releases

**Sequence authorized by the owner 2026-10-30** (proposal:
`.git-exclude/release/0.90-scope.md`). Levels follow the policy above; patch
numbers are assigned at each cut, not reserved here.

> **How to write in this file** (architect's rule, 2026-11-07, after measuring
> that his own rows added **24,134 B in one session** to a file already 4.5× over
> its budget). A row is **a summary and a path**, not the record: name the thing,
> its level, its state, and the file that holds the reasoning —
> `rfcs/accepted/NNN-*.md` or `.git-exclude/reviewed/*`. Those are durable and
> this file is a schedule. **Rows are keyed to sequence, never to a predicted
> version number** (RFC 181 §7) — `after RFC 180`, `NEXT`, `after the next cut`.
> The number is assigned at the cut from what shipped.

| Release | Level | Content |
|---|---|---|
| after 0.92.0 | patch | **`worker-build` installs without `--locked`** — hygiene, and **no datum behind it** after RFC 133 §16's retraction. `trunk` is installed `--locked` in four workflows and this is not; a pinned version whose dependency graph floats can produce different output. Worth a cycle on its own merits, with verification that 0.8.4's lockfile still compiles on 1.98.1 |
| after RFC 171 §3 Q1 | patch | **RFC 171 §3 Q2 — now unblocked**: 0.92.2 shipped the credentialed job this needs — the **parity** question: the in-memory double and the D1 adapter must agree on each port method's documented error classes. They disagreed about `Conflict` for eleven releases and the double was the one that was right, so every host test was green over it. **Not host-testable** — `cesauth-adapter-cloudflare`'s repository code needs a worker runtime and real D1, which is exactly the job RFC 170 builds. The half that would have caught the *cause* |
| after 0.92.x | patch | **The `required (Content-Type)` control rests on an absence nothing guards** (found 2026-11-03 reviewing RFC 172). It is sound only while no `Access-Control-Allow-Origin` exists anywhere in this worker — true today, documented in prose at `routes/deletions.rs:70`, and enforced by nothing: `grep -rn "Access-Control" scripts/ .github/workflows/` has no matches. Add a CORS header and **four routes silently lose the control their rows claim** while every gate stays green. **The gate is one line**: assert the repo-wide count of non-comment occurrences is zero |
| after 0.92.x | patch | **A derived check for the workflow count** — RFC 170's stale-phrase pattern guards the *superseded* wording (`thirteen (workflows|names|checks)`), so the **next** workflow added leaves `contributing.md`'s three prose counts stale exactly as this one did. **The architect's specification error**: a pattern over past wording is a regression guard and cannot see a future drift. `drift-scan.sh` already has four derived checks; this one counts `.github/workflows/*.yml` and the manifest's `release` array and asserts the prose numerals match |
| after 0.92.x | patch | **Extend the staleness discipline to `e6_mechanism_check`'s arms** — removing the last row that uses a mechanism leaves its `case` arm matching nothing, and **nothing fails**: the scanned-but-never-matched rule covers `NAMED_NON_HANDLERS` and the exemption lists, not the mechanism table. Found while scoping RFC 174's removal, which will leave exactly that dead arm (`preview-token binding`) and removes it by hand. Same lesson RFC 152 half D's cycle taught: a gate's unused code path is not a working code path |
| after 0.92.x | patch | **`unused_imports` is denied in `cesauth-backend` only, and `core`/`frontend` have three live warnings to show it matters** — `ClientId` in `service/revoke.rs`, `js_string_literal` in `templates/login.rs`, `frame_with_flash` in `templates/security_center.rs`, all pre-existing (found during RFC 174's cluster deletion, which could not have caused them). RFC 157 rejected a command-line `-D` because it reaches dependencies too; **the crate-attribute route was always available for the other crates and was never taken**. `contributing.md` already calls this "the one gate with no workflow of its own" |
| after 0.92.6 | patch | **Build RFC 028 Step 5's budget check — the rule it enforces is six releases old and has never had a gate.** Step 5 already specifies it as runnable bash (`CHANGELOG_BUDGET_BYTES=$((80*1024))`, `ROADMAP_BUDGET_BYTES=$((40*1024))`); it was never built, and that absence is the whole reason a derived figure drifted in prose for months and two reader-facing surfaces carried a wrong account of why. **Belongs in `scripts/drift-scan.sh`**, beside the release-reconciliation check, not in a new script. **Green on arrival**: after this cut `CHANGELOG.md` is **63,275 B of 81,920** (18,645 B headroom, ~6 cuts at the recent 2.9 KB/entry), so the CHANGELOG half passes the day it lands — the E7 and RFC 178 lesson applied in advance rather than after a red `main`. **The ROADMAP half does not** (next row), so the check must ship with that side exempted by name and dated, the `E6_BEARER_LEGACY_EXEMPT` / `KNOWN_NO_STYLESHEET` shape: reporting on every run, failing as stale the moment the file drops under budget |
| after RFC 168's backstop | **minor** | **`ROADMAP.md` is 184,474 B against RFC 028's 40,960 B budget — 4.5× over, ungated, and RFC 028's own diagnosis of it is wrong.** Re-measured 2026-11-07, by section: **`## Planned (0.x)` is 172,048 B — 93.3% of the file.** `## Shipped` is **6,096 B, 3.3%** — so **RFC 028 Requirement 3 / Step 3, which says to archive older *Shipped* rows, addresses 3% of the problem**, and its Outstanding note's *"61 shipped rows inline"* blamed the wrong section. Inside Planned: 42 table rows totalling ~43 KB (20 completed 24,891 B, 21 open 18,305 B) and **1,963 lines of bullet prose below the table, ~121 KB**, which is the actual bulk — still describing work shipped in September (`Shipped 2026-09-15`), carrying test counts from **801** tests against today's **1,675**, and embedding SQL blocks. **The defect is that the planning narrative was never pruned as items shipped**, not that the Shipped table grew. Needs its own cycle and real judgement — 1,963 lines, each needing "did this ship, and is any of it still true?" — which is why it is not a `sed`. **Sequence it after the level backstop**: a file nothing checks will drift again, so the gate (RFC 028 Step 5, its ROADMAP half exempted-by-name until this lands) should exist first. The architect's own row-writing rule is now in this file's header, but **that governs 18 KB of 184 KB and does not fix the breach** |
| after 0.92.7 | patch | **Partition the RFC 179 census by reachability — the number currently overstates the gap by more than 2×, and the ambiguity is the architect's.** Finding B of `.git-exclude/reviewed/179-stylesheet-and-census-review.md`. The gate reports `96 = 1 styled + 95 not-yet-styled + 0 unclassified`, but **67 of those 95 cannot render at all** — they come from the 17 imported primitives, every one of which has zero call sites (R2a's own 0.82.0 entry: *"referenced by nothing yet"*), and all 9 computed-`class=` sites live there too, so all 12 resolved names are unreachable as well. Reachable today: **29** in `pages/`. Target shape: `96 = 1 styled + 28 reachable-but-unstyled + 67 unreachable (uncalled primitives, RFC 131 R3) + 0 unclassified`, `unclassified` still 0. Two reasons beyond tidiness: a reader reacts to the wrong number, and **when RFC 179 §8 imports `components.css` the gate will score as fixed a large set of classes that still never render.** Also fold in Finding A: drop *"no `<Badge` usage exists in scope"* from the declared-out grounds, or mark it explicitly as context — it expires when R3 lands while the non-enumerability reason does not, and a correct exemption whose stated reason goes stale first is the inverse of the trap these gates exist to close |
| after 0.92.7 | patch | **`trunk` cannot be installed on this machine, so one whole surface is unverifiable locally by anyone.** `cargo install trunk --locked` fails compiling `libdeflate-sys` (transitive and non-optional, via `oxipng`) against GCC 16.2.1 — a hard macro-expansion error in its SIMD template code, with no newer `libdeflate-sys` published; a `CFLAGS` relaxation and a dependency bump both failed, and executing a downloaded prebuilt binary was correctly declined rather than routed around the session permission policy. **Consequences, both now load-bearing**: (1) the frontend static asset's size and hash are unmeasurable here — **the long-standing `317,718 B` figure has never been independently confirmed, by the dev team or the architect**, and only CI's `Trunk release build` exercises it; (2) `wrangler deploy --dry-run` refuses to run without `crates/frontend/dist`, so even the **Worker** bundle needs an empty `dist` created by hand (sound only because `LEPTOS_JS`/`LEPTOS_WASM` are hardcoded consts at `leptos_shell.rs:85-86`, not read from it) — and the failed `make build-frontend` at the 0.92.6 cut **deleted** the stale `dist` that had been making the measurement possible; (3) `crates/frontend/index.html`'s dev-parity question and the whole browser suite are `observed` from the dev team's runs, never `exercised` by review. Options: pin a `libdeflate-sys` that builds, vendor a Trunk binary through an approved path, or replace Trunk's role with the `cargo build` + `wasm-bindgen` + `wasm-opt` sequence the dev team already proved equivalent for everything but the `-Oz` pass |
| after RFC 179 | patch | **The server-rendered half is mostly unstyled too, and nobody has measured it until now.** Found 2026-11-07 writing RFC 179's handoff, recorded as **RFC 179 §8.1** and scoped out of it deliberately. RFC 178 said the *end-user* app ships no stylesheet — true and incomplete. The server-rendered surfaces **do** have one, `BASE_CSS` in `templates/chrome.rs`, and it covers a minority of what they use: **75 distinct class names across `admin/`, `tenancy_console/`, `tenant_admin/` and `templates/`, against 22 class selectors `BASE_CSS` actually defines — 17 styled, 58 with no rule anywhere.** `btn-primary`, `card`, `data-table`, `badge-ok`, `alert-info` and 53 more render unstyled on the operator console today. **Needs its own measurement before a fix**: these directories write `class=\"…\"` **escaped inside `format!` strings** (31 sites), which the matcher used for the CSR census cannot see at all, so the 75 must be re-derived with all three attribute forms. **And it makes RFC 179 §8's consolidation a three-stylesheet question, not two** — `BASE_CSS` (server), the imported `base.css` (CSR), and RFC 176 §6.2/§6.3's typography tokens, with `design_tokens.rs` already duplicating four colour values across two of them, which is what made RFC 176 §6.1b necessary |
| **R3's handoff, as a required section** | — | **Six sidebar destinations in R2b's shells have no registered route.** `/admin/console/investigate`, `/admin/tenancy/users`, `/admin/t/:slug/{roles,groups,oidc-clients,audit}` — verified at review by diffing all 27 comment-stripped path literals in the new components against `lib.rs`. **Harmless now** (dormant, nothing routes them) and correctly out of RFC 180's scope, but **six sidebar links 404 the moment R3 mounts these shells**. Named in inline comments today, which is the wrong home: R3 will be editing those files and needs it in the handoff. **Nothing to build** — this is a note that must reach R3's dispatch |
| after RFC 168's backstop | patch | **Share route constants between backend and frontend — the RFC 108 exclusion now has evidence, not just principle.** `drift-scan.sh`'s RFC 108 check excludes `pages/`, `app.rs` and now `*/components/*` (widened at RFC 180, correctly: same CSR reasoning, latent only because `primitives/` has no `href`). Its comment has promised a follow-up RFC on shared route constants since RFC 108. **RFC 180 is the measured case**: 27 live path literals in the new shells, **three wrong and fixed by hand** (`/admin/console/dashboard`, `/admin/t/{slug}/overview`, `/me/sessions`), **six pointing at routes that do not exist**, and **zero of the nine caught by any gate**. Also one route written two ways in two files — `/admin/t/{s}/roles` and `/admin/t/{tenant_slug}/roles` — two conventions inside one cycle, which is what a shared constant prevents. Sequence after the backstop |
| after RFC 168's backstop | patch | **`for_each_key`'s exhaustiveness pin and its iterated array are not checked against each other** — `crates/core/src/i18n/tests/lookup_completeness.rs`. The `match` arm pins every variant (a compile error if one is missed); a **separate** hand-written `let all = […]` array is what the completeness and dedup tests actually iterate. **Only the pin is enforced**: a key added to it but omitted from the array compiles, passes both tests, and is silently uncovered by the two tests whose entire job is completeness. RFC 180 added 41 keys by hand to both lists and got it right — verified at review, all three sets identical at **212** — but nothing made them. Fix: assert the two agree, or derive the array from the pin with a macro |
| after 0.92.x | patch | **No gate budgets the artifact that is the user interface.** `bundle-size.yml` explicitly excludes `crates/frontend/dist` as "a build product" and `trunk-release-build.yml` only `test -f`s the filenames, so `cesauth-frontend_bg.wasm` — **317,718 B gzip, a third of the Worker's 889 KB** — has no budget while the Worker's does. Found when RFC 177's reorder moved the frontend wasm by +180 B and left the Worker's unchanged, because those pages are CSR-only: **the architect's handoff predicted the wrong artifact would move.** Third instance of the same shape, with the axe gate's two anonymous pages and the token file that is not the user's |
| in 0.97.0 | **patch-shaped, shipping inside a minor** | **The audit export silently drops the date range an operator set — found 2026-11-10 while scoping slice 2, live in shipped `0.95.0`.** `crates/frontend/src/pages/operator/audit.rs:246-252` renders exactly three hidden fields — `csrf`, `subject`, `event` — and `audit_export.rs:55-56` reads **`since` and `until`** as Unix seconds. The replaced template's own export form sent five (`subject`/`event`/`since`/`until`/`format`). So an operator who filters to a period, sees that table, and clicks **Export CSV** downloads **everything**, with no indication the period was dropped — and the export's own audit record builds `filter=` from `event_exact` only, so the record does not show it either. **Squarely the owner's philosophy**: a control that is shown, accepted, and then ignored is the definition of a UI that misleads. **And the miss is mine**: slice 1's report parity table claimed the CSR export form carries *"the same four hidden fields plus `csrf`"*, which is false, and I accepted it and signed the tag on it. Fix: convert the two RFC 3339 filter inputs to Unix seconds into `since`/`until` hidden fields, with a host test over the conversion and an exercised export whose row count differs from the unfiltered one. **Not released separately** — slice 2 is the cut in front of it and this is small; a patch argument exists for the pair and is not being made. **RETURNED 2026-11-10, filed with slice 2's report at `.git-exclude/review-request/131-slice2-chain-status-report.md`.** Fixed via the existing `parse_rfc3339_to_unix` (confirmed to compile for `wasm32-unknown-unknown` under `csr` before relying on it — the §6 stop condition did not fire), no second parser. **Exercised over real HTTP against the project's 268-row accumulated audit log, not just asserted to render**: an unfiltered export returned 50 rows (the export's own default cap); a `since`-narrowed export returned 11 from the same data; `until` checked independently too. First attempt picked a `since` cutoff that still left all 50 capped rows inside the window, so both exports returned 50 by coincidence of the row cap rather than the filter doing nothing — caught by reading the returned rows' own timestamps before concluding anything, then re-run with a tighter cutoff that moved the count |
| after 0.97.0 | patch | **`audit_page`'s 545 lines stay until parity is real — and parity was claimed, not met.** RFC 131 R4 says each slice deletes its template; `0.95.0` deferred the deletion to review, which was right. Reviewing it at 0.97.0 scoping found **two gaps, not zero**: the export form's missing `since`/`until` (fixed in 0.97.0, row above), and **18 catalog lookups replaced by 26 hardcoded Japanese literals**, so that one screen lost `Locale::En` coverage the template had. The second is not slice 1's invention — **no CSR page under `pages/` has ever used the catalog** (`clients`, `console`, `tenancy` are all zero) while RFC 180's imported `components/` all do — which makes it a convention split to decide, not a regression to pin on one slice. **So this row is blocked on the locale question below, not on more work.** Once that is answered, the deletion is a deletion: zero callers, one `pub use` in `admin.rs:37`, and four doc-comment references in the CSR replacement that must be re-pointed at a git revision rather than a deleted path |
| after 0.97.0 | patch | **`cargo check` emits 13 warnings across three crates and nothing fails — and 8 of them are a census of exactly this programme's debt.** Measured 2026-11-10: `cesauth-backend` 8 (`read_status`; `CronRecord`; and **six** in `tenancy_console/overview.rs` — `CountRow`, `StatusCountRow`, `PlanRow`, `read_counts`, `scalar_count`, `read_plan_breakdown`), `cesauth-frontend` 4, `cesauth-core` 1. Every one of the eight is a finished reader or row type left uncalled by `580eeba`, including the whole of the **operator tenancy console** RFC 131 §0 says *"has the same shape … and not yet scoped"*. **The compiler has been printing the backlog on every build.** Two things, not one: deny `dead_code` (or allow-with-reason, per site) so the count cannot grow unobserved — the twelfth instance of a documented expectation with no gate — and clear `core`/`frontend`'s `unused_imports`, which the row above already names. Keyed after 0.97.0 because slice 2 removes one of the eight on its own |
| after 0.97.0 | patch | **15 of the 42 audit kinds `route-contracts.md` claims are produced nowhere in the code, and that column has no gate.** Measured 2026-11-10 against `EventKind`'s own string mapping. The dev team found one (`audit_chain_verified`, for the operator-triggered re-walk, which writes **no** audit event at all); the class is 15. **Partitioned only as far as actually checked**: **9 look like stale renames**, matched by substring (`bucket_verified`→`admin_bucket_safety_verified`, `totp_enrolled`→`mfa_enrolled`, `totp_disabled`→`mfa_disabled`, `totp_recovered`→`mfa_recovery_code_used`, `anonymous_session_started`→`anonymous_created`, `anonymous_session_promoted`→`anonymous_promoted`, `admin_token_minted`→`admin_token_created`, `user_created`→`admin_user_created`, `threshold_set`→`admin_threshold_updated`) — those routes *are* audited and the document is stale; **6 have no match** (`audit_chain_verified`, `config_applied`, `config_edited`, `passkey_registered`, `role_assignment_created`, `role_assignment_deleted`), of which **exactly 1 was verified in its handler — sampled 1 of 6, not ruled out**. **The gate that exists checks that routes are *documented*, never that a row's claim is *true*** — in the one file every route gate reads. A ~20-line comparison closes it. Whether `verify_now` should audit at all is a separate decision |
| after 0.97.0 | patch | **Even a correctly-detected export truncation is announced only to a reader who is not there.** `audit_export.rs:97-99` sets `x-cesauth-export-truncated: true` — a **response header**, which a browser download discards, and the form POST is the only path a human uses. `core/src/admin/service/audit_export.rs:52` says *"The caller should surface"* it; the caller surfaces it where nobody looks. **"Surfaced" must name its reader**: an operator who downloads a short file still has no way to learn why it was short. Distinct from the 50-row row above — that one is the cap being wrong, this one is the signal being invisible even once the cap is right. Needs a UI decision (a `fetch` can read the header; a form POST is a navigation), so not a one-liner |
| after 0.97.0 | patch | **`rust-version = "1.85"` has never been verified for any crate, and `0.96.0`'s advisory fix made it false for one.** Raised by the **localcache** team 2026-11-10 (`.git-exclude/upstream/localcache/receive/localcache-to-cesauth-2026-11-10.md` — they wrote RUSTSEC-2026-0459 itself, and confirmed our analysis and fix) and **verified here, with their mechanism corrected**: `rusqlite 0.41.1` declares `rust_version = 1.89.0` and `libsqlite3-sys 0.39.1` declares `1.88.0`, against the workspace's declared **1.85**. But `crates/migrate-test/Cargo.toml` is **the only member that does not carry `rust-version.workspace = true`** — every other crate has it on line 11 — so that crate never claimed 1.85 at all, **by omission rather than by decision**. **The larger finding is that no CI job builds on 1.85**: `rust-toolchain.toml` pins 1.98.1 and nothing tests the declared minimum, so `rust-version` has been neither true nor false, just declared. Decide whether 1.85 is a real promise (then gate it, and `migrate-test`'s omission becomes a decision to write down) or drop the declaration. Nothing is broken today: every crate is `publish = false` and builds on the pinned toolchain |
| **after 0.98.0, before RFC 131 slice 3** | **minor** | **RFC 185 — multilanguage is required, and the CSR app has no locale input at all. ACCEPTED 2026-11-11**, `rfcs/accepted/185-multilanguage-is-required-and-the-csr-app-has-no-locale-at-all.md`. **Dispatches as §5.1 plumbing + §5.2 gate first** (one cut), then §5.3's **177** literals per screen — the gate before the conversion, so the backlog cannot grow while it is being paid down. **§5.5 stays open and does not block**: whether `En` is the second locale or more are wanted, and ADR-013's own Q1 (a `/me/preferences` override outranking `Accept-Language`) goes live the moment users have a choice. `Locale` is a **closed enum requiring a recompile per locale** by deliberate ADR-013 design, which is a real constraint if the answer is "several". The owner: *"Multilanguage support is required. Excuse me but I did not know of the 'Japanese-only written down as policy'."* **And they were right not to recognise it — it was never a policy.** ADR-013's **out-of-scope** list defers admin i18n to *"i18n-3 territory **if/when demand surfaces**"*, decided because nothing was deployed; the owner has now supplied the demand, which is the condition the ADR wrote. **The deferral hardened into law by citation**: RFC 072 calls it a *constitution* and derives a permanent `<html lang="ja">` from it, 078 calls it an *i18n contract* whose violation is English appearing at all, 073/077/105/106/109/113 all cite it, `operator_shell.rs:9` attributes it to **RFC 034** — which is *introspect handler wiring* and says nothing about locale — and **my own slice 2 handoff wrote it as a "resolved decision — do not re-open"**. Nine documents, none of them the decision. **Measured, and the RFC's own first figures were wrong — corrected 2026-11-11 at dispatch scoping, commands in the handoff**: `pages/` holds **177** non-test Japanese literals across **5 of 18 files** and **0** `lookup()` calls (the RFC said 175; recounted excluding `#[cfg(test)]` bodies and comment lines). `components/` is **0** non-test — its 4 are `auth_shell.rs` test assertions, and the RFC's table read them as production literals, while `components/` (54 lookups), `admin/` (18) and `templates/` (63) all use the catalog — so every RFC 131 slice converts a catalog-using template into a page that cannot consult it, and **four slices remain**. `leptos_html_shell(_req, _env, title, lang)` **ignores the request** and takes a hardcoded `lang`: `"en"` at 7 sites, `"ja"` at 3; `resolve_locale` is never called from it, and it is called at **8** sites in **4** files, not the 18 the RFC claimed — **18 is `frontend/src/admin`'s `lookup(` count, which I conflated with it**. **And the RFC's headline is wrong too**: `app.rs:64`'s `mounted_locale()` already reads `document.documentElement.lang` through `Locale::from_primary_subtag` and **has no caller** — its own doc comment says so. Third uncalled-reader in three releases, and invisible to the compiler because it is `pub`. Components accept a `Locale` prop that is always `default()`/`Ja`. **Ordering is the proposal**: plumbing **plus a gate** before slice 3, then the 175 converted per screen — the other order buys four more slices of debt. Also closes a non-policy defect: `<html lang>` is a literal unrelated to the requester, which drives screen-reader pronunciation. Evidence term `reviewed`, not exercised |
| after 0.99.0 | patch | **27 natural-language `<title>` literals reach the shell, and no gate sees them.** Measured 2026-11-11: 8 at the `leptos_html_shell` call sites, 19 more at the `operator_json_api::shell` / `tenant_admin::json_api::shell` wrappers — 11 JA, 8 EN, 4 of them `format!` with a tenant display name interpolated. They are outside §5.2's scope by construction (the gate watches `crates/frontend`, these are in `crates/backend/src/routes`), so §5.3 pays down the body of a screen while its `<title>` stays pinned. Belongs with §5.3's per-screen conversion, not before it: a title is a `MessageKey` the same way the body's strings are, and the `format!` four need a key with an interpolation slot |
| after 0.99.0 | patch | **The whole of `components/` is dormant, both shells included, and it holds 12 hardcoded English strings nobody has seen.** Measured 2026-11-11 while scoping RFC 185: `grep -rn "<AuthShell\|<OperatorShell\|<TenantAdminShell\|<ConfirmDialog\|<DensityToggle\|<RoleImpact"` finds **zero** mount sites outside `components/` itself — so RFC 179's *"all 17 imported primitives have zero call sites"* understates it: **the two shells have none either**, and RFC 180's 54 catalog calls have never executed. Three of the twelve matter beyond the count. `operator_shell.rs:108` is **`"Safety"`, one English word in the sidebar**, between ten `lookup(…, LOCALE)` siblings, in the shell whose module doc declares the console Japanese-only — the slice-2 register defect, imported and accepted at RFC 180 review. `tenant_admin_shell.rs:126-130` is **mixed-language by construction**: `"Read-only"` then `{lookup(AuditorRoleReadOnly, locale)}` then `" Only the Audit section is accessible."` inside one `role="status"`, so a `ja` request renders English-Japanese-English. And `tenant_admin_shell.rs:160` labels the `/subscription` route **`"Settings"`**. `components/domain/role_impact.rs` is a fourth, different problem: it composes a sentence from `"Grant "` `{role}` `" to "` `{subject}` `" for "` `{scope}` `"."`, and **no assignment of translations to those fragments yields correct Japanese** — the verb goes last — so it needs one key with placeholders, not a `lookup` substitution. **Nobody can see any of it**, which is why 0.99.0 baselines it by ceiling rather than converting it blind; it is RFC 131 R3's to fix when R3 mounts them, and the ceiling is what stops it growing meanwhile |
| **before RFC 131 slice 3** | patch | **F-C — there are 15 hardcoded `lang` attributes inside the frontend, and the §5.3 flip is two edits per screen, not one.** Found at RFC 185 round 1 review; `grep -rn 'lang="' --include="*.rs" crates/frontend/src`. **12 are `<main lang="ja">` on live, routed CSR operator screens** — `console.rs` ×7, `tenancy.rs` ×3, `audit.rs`, `audit_chain.rs`, `clients.rs`, every component routed in `app.rs`. **Flipping a converted screen's `<html lang>` while leaving `<main lang="ja">` inside it leaves an element-level override that wins for that whole subtree**: the document would claim English and every word of content would still be announced as Japanese — strictly worse than today's truthful literal, which is the same trap D1 was written to avoid and which D1 missed because it only ever looked at the shell. The other **3 are `<html lang="ja">` in the server-rendered frames** (`admin/frame.rs:133`, `tenancy_console/frame.rs:102`, `tenant_admin/frame.rs:153`) — exactly the markup rule RFC 072 `:96` derived from the deferral, all three holding a `Locale` they ignore for `lang`, while `templates/chrome.rs:320` next door does it correctly as `lang="{lang}"`. **Their reachability is unmeasured and must not be assumed**: `safety_page` turned out to have zero live callers, documented at `routes/admin/console/safety.rs:30-48`, so each frame needs the same call-site check before any claim about users. **This row belongs in §5.3's handoff, not discovered during slice 3** |
| after 0.99.0 | patch | **F-A — the i18n gate's reach is smaller than my own handoff claimed, and the form it misses is the dominant one.** The handoff's §1 says *"a natural-language literal anywhere in `crates/frontend/src` fails the build"* and its F2 named the false-negative class as *"an English `attr:title`, an `aria-label`, a helper's return"*. **It left out every string inside a `format!` raw-string HTML template** — which is how `admin/`, `tenancy_console/`, `tenant_admin/` and most of `templates/` are written, so clause (b) sees nothing there and clause (a) sees only Japanese. **Honest wording, to be used from here**: the gate bounds the **Japanese** debt exactly, in any literal, in all six directories; it bounds the **English** debt only where a literal is a standalone `view!` text child, i.e. `pages/` and `components/`. **Third appearance of this exact blind spot in these exact directories** — the row above on the stylesheet census already records *"these directories write `class="…"` escaped inside `format!` strings (31 sites), which the matcher used for the CSR census cannot see at all"*, and I wrote F2 without re-reading it. Widening clause (b) to reach `format!` templates needs its own measured hit list first (the G1 discipline), which is why it is a row and not a patch to the gate. **UPGRADED 2026-11-11 from a described limitation to a demonstrated one, on the first screen converted after the gate shipped.** `pages/operator/audit.rs:321` is `<th scope="col">"Seq"</th>` — English, in a `<th>`, on a screen the gate certifies at **`cjk 0 + en 0`** against a ceiling of 0. Clause (b) requires the literal to be the entire trimmed content of its line, and that one shares its line with its own tags. **So "converted" cannot be inferred from a ceiling of 0, and every future screen's 0 is a weaker claim than it reads** — which is the generalisation worth carrying, not the one literal (that one is being wired to `AuditViewerColSeq` in screen 1 round 2) |
| after 0.99.0 | patch | **F-B — 48 of 55 server-template files make zero catalog calls, so RFC 185 §3 is wrong a third way.** Measured at round 1 review with `grep -c 'lookup(' ` per file. `admin/` has **11** files and exactly **one** uses the catalog — `audit.rs`, holding all 18 of the lookups §3 credited to the whole directory. **All 21 `tenancy_console/` files use none.** **16 of 19 `tenant_admin/` use none.** Only `templates/` is genuinely catalog-driven, 4 of 5. So §3's conclusion *"the catalog is used everywhere except the screens the project is actively migrating to"* is false for the server templates too: A7 corrected it for English in `components/`, and there the catalog is the **exception**, not the rule. **Their absolute size is unmeasured**, because the matcher cannot see them (F-A) — so this row is blocked on F-A, and the number must be measured before anyone scopes the conversion. Note `admin/frame.rs` threads a `Locale` into a page with 0 lookups, which is the shape that makes the figure easy to misread |
| after 0.99.0 | patch | **Two one-line documentation inaccuracies from the 0.99.0 cut, recorded rather than fixed in a round 2.** ADR-013's new amendment says no new literal may land in *"`pages/` or `components/`"* while the gate scans six directories — understated, though per F-A closer to the practical truth than the gate's own stated scope. And the new `drift-scan.sh` section's header comment calls the table *"eighteen numbers"*, a prose count that goes stale on the first conversion; it should name the array instead of its current length. Also fold in the corrected form of §9's assertion 2, which was mine and was written as a line count over a word rather than the property it checked: `grep -rn "mounted_locale(" --include="*.rs" crates/ | grep -vcP '^\S+:\d+:\s*(//|///)'` → expect 1 |
| after 0.99.0 | patch | **The architect's CI waiter could declare a cut green before GitHub had created every check run, and on `884f92c` it did.** Found 2026-11-11 at the 0.99.0 cut. The project's **14** is the release-***workflow*** count — `.github/release-gate-manifest.json`'s `release` array, 14 entries, `fuzz.yml` declared off the release path with a reason — and every "CI 14/14 green" claim in this file, in RFC 170 and in the handoffs is that count and is correct. But a release commit produces **15 check runs**, because `worker-build.yml` emits two jobs (`worker-build` and `runtime-smoke`, `:30` and `:90`). The waiter polled check runs and settled on `pending == 0`, **a condition satisfiable before the last check run exists**: its first poll on `884f92c` saw 14, it settled on 14, and `gh api …/check-runs` for that same commit now returns **15, all `success`** — so the tag was honest by luck, not by construction. A check created after SETTLED that then failed would have been invisible to it, and *"CI 14/14 green"* is a claim two signed tag messages make. **Fixed in the waiter for this cut**: settle only when nothing is pending **and** the check-run count has been stable across two consecutive polls, and print the total so the figure is visible rather than assumed. **Still worth a row** because the waiter is a scratch script, not in the repo, so the next session rewrites it from scratch — the durable fix is either a checked-in script or a one-line rule in `contributing.md` §CI gate parity that the release checklist cites: **14 workflows, 15 check runs, and "no pending" is not "all created"** |
| after RFC 187 | patch | **One audit event's `subject` holds a resource, not a principal.** `crates/backend/src/routes/admin/legacy.rs:122`, `AdminSessionRevoked`, passes a **session id** — not the revoking admin, not the session's owner. Found by the dev team at RFC 187's G1 and confirmed at review; it is a **fourth shape** beyond the actor-equals-subject / different-principal / no-principal split the handoff was built on. **Deliberately not fixed in RFC 187**: D5 bars touching what `subject` means, and redefining a column inside the change that adds one is the wrong order — RFC 187 classifies it `(b)` so the explicit actor is recorded, which makes the event correct about *who revoked* while leaving *what `subject` means here* odd. The fix is to decide whether that event should carry the session as a resource field or the owner as the subject, and it wants its own small decision rather than riding along |
| **after the next cut** | patch | **Two more untracked documents whose in-repo mirroring is unverified**: `.git-exclude/rules/project-instructions-general-common.md` and `project-instructions-rust.md`. I sampled one heading (`## Feature Development`) and did **not** establish whether their content is mirrored in `docs/src/expert/code-style.md` / `contributing.md` — so this row is *unverified*, not *broken*, and says so. **And one piece of good news from the same audit, recorded because I nearly reported it as a risk**: `.git-exclude/rules/000-rfc-lifecycle-policy.md` (617 lines) and the tracked `rfcs/done/000-rfc-lifecycle-policy.md` (700 lines) differ — **and the tracked copy is the superset**, carrying §22's evidence-term amendment (RFC 151) and a project adoption note the private copy lacks. So for RFC 000 the authority is already in the repository and the private copy is the ancestor. Diffing before claiming a divergence is what kept that from being a false finding |
| **proposed, mine to build on the owner's word** | patch | **Prevention: a tracked manifest of the untracked documents, each classified `provenance` or `authority-extracted`, with the stale-entry discipline.** The gate shipped 2026-11-14 catches a tracked file *citing* a normative private directory by path. It cannot catch the two shapes that actually bit: a private document that **nothing cites** but the repo depends on (requirements, external design), and a tracked file that **defers** to one as governing in prose. A manifest closes both: every file under `specs/`, `roles/` and `rules/` gets a row saying which it is, and if `authority`, where in-repo its governing content lives. Gate it the way `I18N_CEILINGS` and `E6_BEARER_LEGACY_EXEMPT` are gated — **a file present on disk with no manifest row fails, and a row naming a file that is gone fails** — so a new private document cannot quietly become an authority. **Why a manifest and not a reminder**: this is the fifth instance of one pattern (ADR-013's deferral cited as settled law by nine documents; `operator_shell.rs` citing RFC 034 for a locale policy that RFC does not contain; the crates.io policy I wrote an RFC against without reading; `strategy §N`; now the requirements spec), and the project's own rule is that **a rule that keeps failing needs a new default, not new wording** |
| after RFC 187 | patch | **Gate the crates.io publish invariant, so the schedule is forced by the tree rather than by recall.** One `drift-scan.sh` section asserting: **`publish = false` on all seven crates ⟺ the *"public surface … may change between minor versions"* sentence stands** at `README.md:158` and `CHANGELOG.md:10`. Fail on either side moving alone, with the message naming which direction and what it implies — sentence gone while unpublished means an API-stability promise the project declines to ship, and `publish = true` while the sentence stands means shipping a library it says may break every minor. **Cheap**: two greps and a count, in the file that already holds nine such checks. **The point is that it needs no calendar** — it fires exactly when the gating criterion's own condition changes, which is the only kind of trigger this project has found to survive, after watching two dateless deferrals harden into policy. Sequence it after RFC 187 because that RFC changes the export format, and a format change is the sort of thing that would move the stability sentence |
| after 0.102.0 | patch | **The CSR operator screens have no shared chrome, and the component that would give it to them is dormant** — raised by the dev team at screen 2's review as *"are two i18n slices in a row quietly expanding what parity excludes?"*. **Answered: no, and it is a row they already have.** Verified: **no page under `pages/` mounts `OperatorShell`** — it exists, was imported at RFC 180, carries its own catalog calls, and has zero mount sites. So the sidebar, role badge and tab nav that `admin_frame()` gave the server templates are absent from **every** CSR operator screen and have been since slice 1 at **0.95.0**, three releases before either i18n slice. An i18n slice is the wrong place to notice it and the wrong place to fix it; leaving it alone twice is correct, and **deciding it silently would not have been.** This row is the restoration, and it belongs with the dormant-components row above |
| **after 0.102.0** | patch | **The i18n gate's totals double-count, and `0.101.0`'s tag says the wrong thing about why nine badges were missed.** Found 2026-11-12 answering screen 2's G1, where the dev team's count (31 new keys + 4 reuses = **35** call sites) disagreed with my `~50` estimate taken from the ceiling of **55**. Re-derived: clause (a) alone matches **41** literals on `pages/operator/audit_chain.rs`, clause (b) matches **14**, and **every one of the 14 is a literal clause (a) already counted** — so the file holds **41** distinct literals, and their key list accounts for exactly those 41 (35 call sites + 6 extra occurrences from five shared keys). **Their count was right; my estimate's basis was wrong.** Mechanism: each badge is its own short raw string ending just after `</span>`, so `"[^"]*CJK[^"]*"` spans from the quote closing `class="badge"` to the raw string's terminator and matches, **markup included** — `">検証未実行</span>"`. Verified: clause (a) reaches **all nine** badges. **So `0.101.0`'s claim that they were "invisible" is false**; the genuinely invisible case is the **three frames' skip links**, where clause (a) really does score 0 because those raw strings continue past the text with more quoted attributes so no fragment ever closes. Two cases conflated, the wrong one signed. **The substantive claim survives** — the badges were unconverted for four releases — and *counted as a markup fragment* is a poor kind of seen. **The gate is unaffected as a gate**: monotonic, ceilings keep their force, conversion still drives a file to 0. This row is for de-duplicating the count so the number reconciles to a file's contents, because a figure nobody can reproduce invites the next reader to distrust the gate |
| after 0.102.0 | patch | **The catalog renders one English word as two Japanese words.** `Status` is `ステータス` while `TenantInviteColStatus` and `TenantDeletionColStatus` are `状態` — all three `En => "Status"`. Found 2026-11-12 checking whether screen 2 could reuse `Status` without silently changing rendered Japanese (it can; the bare key matches that screen's word exactly). Pre-existing and small, but it is a register split inside the catalog itself, which is the thing the catalog exists to prevent. Pair it with the back-link register row above — both are *pick the construction and bring the outliers into line*, and neither is any one screen's |
| after 0.102.0 | patch | **One operator journey, three names for the same screen.** Surfaced by the dev team at screen 2's G1 and sharpened at review: they click screen 1's link labelled **"Chain verification status"** (`AuditViewerChainLink`), land on a page whose `<title>` is **"Audit chain"** and whose `<h1>` is **"Audit chain verification"**. Three names in one click. Converted as-is in 0.102.0 because D1 bars redesign mid-conversion; this row is the reconciliation. Bears on *"users not to be confused or misunderstand"* |
| **designed, ready to ride any cut with room** | **minor** | **F-5, F-6 and a third found measuring them — "the signal exists, the reader does not".** `.git-exclude/reviewed/f5-f6-the-signal-exists-the-reader-does-not.md`, 2026-11-23. The two oldest *open, rowed* security-review findings are the same sentence, and the machinery to close one of them was built six days ago for a different finding. **F-6 verified**: `clean_walk_refused_at` — RFC 184's strongest available signal that a wholesale rewrite may have happened — is stamped durably by `persist_result` and **reaches no reader**; `grep` across `admin/types.rs`, the route and the component returns nothing, so it lives in the KV blob and nowhere else. Fix is one `Option<i64>` through three layers plus two keys, rendered **beside the standing alarm rather than as its own state**, and **the copy is the design**: the literal fact (*"a clean walk was refused"*) reads as *"verification is broken"*, which is the opposite of the truth, so it must name the cause (the alarm is unacknowledged) and the action (acknowledge it and the next run can advance). **F-5 verified**, and **the obvious fix is wrong**: the notice must not go in the file — a CSV a spreadsheet opens must not carry a comment row and a JSONL stream must stay one object per line, so *corrupting the evidence format to carry a warning about the evidence is the wrong trade*. Instead: **tell the operator the 10,000-row cap before they click** (the form says nothing about it today — the best version of *"users must not be confused"* is the one where there is nothing to explain), put the marker **in the filename**, which is the one piece of metadata a browser download preserves, and keep the response header, whose reader was always an API client — the finding was that it was the *only* reader. **F-9, new, found while verifying F-5**: `build_export_filename` carries **one** of the query's six dimensions, so two exports of the same event kind with different subjects or date ranges produce **the same filename** — the browser writes `cesauth-audit-all(1).csv` and an operator's archive holds two evidence files that cannot be told apart, neither carrying the moment taken, the range covered, or the row count. Worse than F-5, because F-5 costs a surprise and F-9 costs the ability to say which export this is; fixed in the same breath, with the moment in UTC ISO-8601 (correct since 0.108.0 slice C) and the truncation marker. **Precedent to cite rather than re-derive**: `resolve_export_limit`'s `max_rows + 1` is exactly the `LIMIT 51` pattern I ruled for the tenancy panels, already in this file with its own doc comment explaining why `max_rows` alone *"looked correct and could never be true"* — the tenancy handoff should cite it. **Scheduling**: all three are Low, none is a vulnerability, all three are finished in design and cheap, so they are ballast for the first cut with room rather than a cut of their own. |
| after 0.108.0 | patch | **The CSR bundle grew 12,841 B for a cut whose visible surface was 11 catalog keys and one console section — 8.5× the per-key cost `0.106.0` measured for 33 keys (+1,516 B).** Recorded at the 0.108.0 cut as a question, not a cause. The frontend links `cesauth-core` and **does not call the verifier** (the only mention in `crates/frontend/src` is a doc comment), yet this cut added 742 lines across nine core files — `verifier.rs` +234, the new `payload.rs` with its own `serde` derive, `ports/audit_chain.rs` +86, `admin/types.rs` +20. **The checkable question**: is dead-code elimination leaving the verifier and its `serde_json` paths in the wasm? Two ways to answer — symbol-level sizing (`twiggy top` on the release artifact, or `wasm-objdump`) to see what is actually linked, or feature-gate the verifier out of the wasm target and re-measure. **Why it is worth answering rather than absorbing**: the budget is 2,621,440 B and this cut took it from 34% to 35%; at 12 KB per feature cut the headroom is ~140 cuts, which is fine, but *not knowing which 12 KB* is how a budget stops being a control. Pair it with the observation that every release since 0.104.0 has reported a bundle delta without once attributing it to a named cause. |
| after 0.108.0 | patch | **`/admin/tenancy` shows one counter where six and a plan breakdown were specified.** Same shape as the tenant-detail finding above, smaller blast radius: `/admin/tenancy.json` serves `{"tenant_count": n}` and the CSR overview renders that single number, while the unreachable template (`tenancy_console/overview.rs`, 24 literals) renders tenants active / suspended / soft-deleted, organizations, groups and active plans, **plus** a plan-breakdown table. Also unrecorded. Pair it with the tenant-detail decision: both are the same question — is the tenancy console finished? — and answering it once is cheaper than twice. Also outstanding from the same ruling: `admin/operations.rs` (4 literals) and `tenancy_console/tenants.rs` (12, the CSR list dropped status and the created timestamp) need the panel-level check Class 1's deletions get, to confirm which class they belong to. |
| needs scheduling, mine | patch | **`CHANGELOG.md` is over RFC 028's ~80 KB budget by a quarter** — ~100 KB at the 0.106.0 cut — and the file's own header claimed *"45 KB of the ~80 KB budget"* until that cut corrected it. The budget is the half of RFC 028's rule that was **not** derived from anything else (the *"~5 minor versions"* figure was derived **from** it, per the 2026-11-07 note), so it is the half that still means something. **The split is its own cut**: move a minor range into `docs/changelog-archive/` split to a floor rather than to just under the ceiling, as the 0.92 split did (74,482 B → 30,034 B at the 0.95.0 cut); delete RFC 028's stale five-minor figure in the same commit; and build the gate RFC 028 Step 5 already specifies, since an unenforced byte budget is how this one went 21% over without anything noticing. Cadence is the driver, not entry length — releases per minor went 1.0–1.17 (v0.31–v0.49) → 2.90 (v0.70–v0.79) → 4.00 (v0.89–v0.92) while mean bytes per entry **fell**. |
| needs scheduling, mine | — | **§5.3 is not closed by the thirteen operator screens, and the remainder includes the sign-in page.** Measured from `I18N_CEILINGS` at `c55ba60` while reviewing screen 5 round 2, after the dev team's covering message claimed *"this closes RFC 185 §5.3"*: **65 files still carry 956 counted literals.** Breakdown — **789** across 44 files in the three server-rendered families (this is the *"~790"* row, now exact); **136 across 10 live, routed CSR pages with no slice plan at all**; 22 across the seven `components/` RFC 180 chrome files, **all dormant** (mounted by no page, already rowed); 1 in `templates/chrome.rs`; and 8 declared carve-outs under `pages/operator/`. The never-rowed 136 is not back-office code: `pages/security_center.rs` **31** and `pages/sessions.rs` **18** (every signed-in user), `pages/totp.rs` **17**, `pages/tenant_admin/*` **62**, and `pages/login.rs` **8** — **`/` and `/login`, the first screen anyone sees**. Thirteen operator screens negotiate; the sign-in page does not. **Scope the successor slice from this population**, and note that `login.rs` is reached before any session exists, so its locale comes from `Accept-Language` alone and ADR-013 Q1 (a stored preference outranking it) does not apply there yet. **Nothing may record §5.3 as closed**: it would be the fourth done-claim retracted against this tree, and the first we would have caught only after signing it. |
| after 0.106.0 | — | **The negotiation gate closes two directories, and the sentence shipped with it is wider than its own `find` roots.** Verified 2026-11-17 reviewing screen 5: repo-wide **22** files call `operator_json_api::shell(` or `leptos_html_shell(`; the gate scans **13** (`routes/admin/{console,tenancy_console}/`). Of the nine outside, two define the helpers and **six non-definers do not negotiate** — `admin/tenant_admin/json_api.rs`, `invitations.rs`, `me/security.rs`, `me/sessions.rs`, `me/totp/disable.rs`, `ui.rs`. That is the right scope for §5.3 and the wrong scope for the gate comment's claim that a *"thirteenth shell-rendering route landing without ever negotiating at all"* is now caught: a future operator screen placed anywhere else escapes it. **Widen the roots when the next family converts**, and in the same pass drop the gate's `case` exclusion of `leptos_shell.rs`/`operator_json_api.rs`, which cannot match anything the two roots return — dead code presented as load-bearing. |
| needs an RFC, mine to write | — | **Server-produced operator-visible error copy reaches a negotiated screen untranslated.** Found 2026-11-17 reviewing screen 5: `pages/operator/clients.rs::error_message_from_body` returns the backend's body verbatim whenever it is non-empty, so `op_error_response`'s English — *"unknown client"*, *"a client with that id already exists"*, *"storage error"* — renders inside `lang="ja"`. Pre-existing and **cross-cutting**: every console screen that displays a write failure does the same. **Not a copy slice** — those strings are the JSON API's error bodies, so changing them changes what an API caller receives (a surface-contract change), which means the wire contract is decided first and the catalog second. Screen 5's §3 named four wire values it deliberately left untranslated and should have named this fifth channel too. |
| after 0.106.0 | patch | **Two reused catalog keys now have names that lie about their scope.** `TenantDeletionColActions` is looked up on three screens (`tenant_admin/deletions.rs`, `pages/operator/tenancy.rs`, `pages/operator/clients.rs`) and `TenantDeletionCancelButton` on two; only one call site of each is a tenant deletion. The **values** are right and the reuse was mine to approve at screen 5's G1 — the defect is that a key named after the first screen that needed it becomes a wrong name the second time it is reused, and this catalog's reuse rate is climbing with every slice. Mechanical rename (`CommonColActions` / `CommonCancelButton`, the enum, the `lookup` arm, **both** `lookup_completeness.rs` lists, every call site), **no rendered change**, belongs in a tidy-up cut rather than in a copy slice. |
| **in 0.101.0's record** | — | **A bundle delta is not what this project has been reporting, and the version string alone moves it by hundreds of bytes.** Found 2026-11-12 preparing the 0.101.0 cut, when the artifact came out **829 B smaller** on a release whose only compiled-input change was `0.100.0` → `0.101.0`. Run down rather than waved at: the build **is** deterministic (two consecutive builds byte-identical), `cf34d37`'s tree rebuilt in an isolated worktree reproduces 0.100.0's recorded figure **exactly, sha included**, and `git diff cf34d37 -- crates/` is empty. **The decisive test**: `cf34d37`'s tree with *only* the version string changed builds a wasm **byte-identical** to 0.101.0's, sha `4d1a50c22917c598`. So seven same-length characters move the gzipped artifact by **829 B**. **The 0.96.0 row put this effect at +16 B** — it is two orders of magnitude larger. **Consequence**: a delta below roughly a kilobyte cannot be attributed to a release's code, and tag messages here have been attributing deltas of exactly that size. The control is cheap and now known — rebuild the previous tag's tree with the new version string and diff against *that*. Worth folding into `docs/src/expert/contributing.md` beside the release checklist, and worth re-reading past bundle claims against |
| **after 0.101.0** | patch | **The dev team ran a non-canonical test command, and half of that is my handoff's fault.** The round-2 report gave host tests as **1,723/0/4 across 17 lines** against F3's 1,711/12 and explained it as F3 *"measured a different way"* — a correct diagnosis whose consequence was missed. Measured here: the canonical command gives **1,711/12, identical to F3** (so the cut moved nothing, as it had to), while `cargo test --workspace` gives 1,723/17 — **not a superset.** It adds `cesauth_migrate`, `cesauth_migrate_test`, `end_to_end` and `migration_chain` while silently dropping everything behind `--features cesauth-frontend/csr`, including `error_message_follows_the_locale_argument`, **the test the previous cut had just added** (canonical: 1 hit, workspace: 0). A bigger number covering less surface. **Reconciling by re-measuring the baseline with the substituted command is what hid it** — both figures became internally consistent and the gap stayed invisible. **My half**: §10 of the handoff said *"the full set from §10 of the screen-1 handoff, unchanged"*, and a cross-reference to a command is an invitation to substitute one. **Already fixed**: `rfcs/handoffs/TEMPLATE.md` now carries the literal canonical command with this episode as its reason. The row remains for the other half — their own §9.3 lesson (*"state the exact invocation, not just the numbers"*) was right and aimed at the wrong target, and it is worth a line in `contributing.md` so it reaches every cycle |
| **in 0.101.0** | — | **The i18n gate's strongest claim was false, and I wrote it into a signed tag.** 0.99.0's CHANGELOG and tag message both say the gate *"bounds the **Japanese** debt exactly, in any string literal, in all six directories."* **It does not.** Found 2026-11-12 by the dev team while widening the matcher: `admin/frame.rs:219`, `tenancy_console/frame.rs:171` and `tenant_admin/frame.rs:213` each render `<a href="#main" class="skip-link">メインコンテンツへスキップ</a>` inside a raw-string HTML template, and clause (a) scores **0** on all three — the quotes in `href="#main"` and `class="skip-link"` break `"[^"]*CJK[^"]*"`. Three rendered Japanese strings on three server frames, and **a skip link is an accessibility affordance**, so this is not a cosmetic miss. Corrected in `CHANGELOG.md` with the counter-examples; the tag message is immutable and stays wrong, which is the cost of having claimed *exactly* about a matcher I had not probed against raw strings. **Closed in 0.101.0** as required change B — a CJK alternative in the HTML-mode clause, since the ASCII-letter floor means the existing HTML clause cannot see Japanese |
| **SCHEDULED, architect owns the timing — owner's directive 2026-11-12** | — | **crates.io publication is not required now and is not deferred either.** The owner: *"it is not necessarily required now. However, it should be **controlled in our schedule**. It will have to be published when it should be."* **So it is a scheduled item I own the timing of and the owner authorizes**, recorded in `docs/src/expert/contributing.md` §Scheduled, not deferred. **Why that wording matters rather than being ceremony**: this project has watched the other shape fail twice — ADR-013's i18n-3 deferral hardened into cited policy once *"if/when demand surfaces"* stopped being quoted, and Q1's *"defer until there's an observable need"* went years with nobody defining the need. **Five criteria with no owner and no review point is the same shape.** The fix is a trigger that fires on its own: **the invariant `publish = false` on all seven ⟺ the *"may change between minor versions"* sentence stands** (`README.md:158`, `CHANGELOG.md:10`). Remove the sentence while unpublished and the project promises API stability it declines to ship; flip `publish` while the sentence stands and it ships a library it says may break every minor. **Proposed as a `drift-scan.sh` check** (next row) so the tree forces the decision instead of recall. Status against the five criteria as of 2026-11-12 follows. **crates.io: status against the five criteria that already existed**, `docs/src/expert/contributing.md` §Publishing to crates.io, dated note 2026-11-12. **One criterion is now satisfied, one is gating, one is cheap-at-the-time, one needed its figures updated.** (1) *A consumer that is not this repository* — **gating and unmet**: every `cesauth-core` caller is in-workspace, and `README.md:158` / `CHANGELOG.md:10` both still carry the *"may change between minor versions"* sentence the criterion turns on. (2) *A name that does not mislead* — unmet but cheap, a `description` and a docs.rs landing page at publish time. (3) *A rename is mechanical but not invisible* — **the section's "six dependent `Cargo.toml` entries" is stale**: re-measured at 0.100.0 it is **12** entries, **1,400** `cesauth_core::` occurrences across **313** files and **24** book pages, so *"cheap, but not invisible"* understates it. (4) first real version would be **0.100.x**. (5) *Publishing hands the version rubric to Cargo* — **already satisfied, by accident**: a caret on a `0.x` crate makes `0.x` the compatibility unit, so a breaking change must bump the minor, and **RFC 181 already made minor the default** — the project's rubric now coincides with what Cargo would impose, which was not true when the criterion was written. **Nothing changes today**: `publish = false` on all seven, no name reserved, rename unscheduled |
| **needs the owner's decision** | patch | **A release gate cannot pass while a third-party Ubuntu mirror is unreachable, and it re-fetches OS font packages on every single run.** Found 2026-11-12 cutting 0.100.0: `browser-tests` failed **three times — 15:08, 15:32 and 16:34 UTC, in the same step with the same packages each time** — `Install Chromium (Playwright's pinned revision)`, which runs `npx playwright install --with-deps chromium` (`browser-tests.yml:80`), and whose `--with-deps` phase does an `apt-get install` of nine font/xfont packages from `security.ubuntu.com`. All three ended `E: Unable to fetch some archives … Temporary failure resolving 'security.ubuntu.com'` → `Installation process exited with code: 100`. **Re-running was stopped after the third**: three identical failures across 90 minutes is not a flake clearing on its own, and further attempts spend CI without new information. **It also cannot be reproduced or cleared locally** — the browser suite needs the CSR bundle, and `trunk` does not build on this machine (its own row above), so this gate is observable only in CI. **No test ran**: the next step's `cat /tmp/wrangler-dev.log` reports *"No such file or directory"*, so the Worker never started and nothing in the job reached this project's code. **Not caused by the cut** — the same job, same workflow, same runner image, concluded `success` on the previous commit `f70339f` at 11:05Z, about four hours earlier. **So a release of this project can be blocked by the availability of a mirror nobody here controls, on every run, with no caching.** Durable fixes, each needing its own measurement: cache the apt payload; install only the fonts the assertions actually need (the axe/contrast checks are the plausible consumers, and that is an assumption to test, not to act on); or drop `--with-deps` and establish whether the pinned Chromium runs on `ubuntu-latest` as shipped. **Deliberately NOT done as part of the 0.100.0 cut**: changing a release gate's command so that a red cut turns green is the thing `rfcs/handoffs/TEMPLATE.md` §12 forbids in those words, whatever the cause, and the fact that this particular cause is external does not make the lever safe to pull mid-cut. **The owner's call is whether 0.100.0 waits for the mirror or whether the gate is reworked first** |
| **needs the owner's decision** | — | **One field has four names, and "users not to be confused or misunderstand" is the stated standard it fails.** Found 2026-11-11 scoping §5.3 screen 1. The core type calls it **`subject`** (`AuditQuery::subject_contains`, `admin/types.rs:522` — there is **no `actor` field anywhere in `AuditQuery`**); the **export CSV header** calls it `subject`; the **URL/form parameter and input id** call it `actor` / `audit-actor`; the **old template** labelled it `Actor (部分一致)` and its column `Actor`; the **current CSR screen** labels both `実行者`. An operator filters on *actor*, reads a column headed *実行者*, and opens a file whose column is *subject* — three words for the thing they just searched for. **Not resolvable inside a localisation cut**: aligning the names touches a route contract (the query parameter) and a downloaded file format (the CSV header), either of which is a caller-visible change, and choosing *which* name is right is operator-facing vocabulary rather than a refactor. **Scoped out of the next cut by name**, which wraps the existing wording in a key and changes no vocabulary. Needs a decision on the term before any of the three is moved |
| after screen 1 | patch | **The catalog has three back-link keys and three different registers.** Found 2026-11-11 answering §5.3 screen 1's G1, where a proposed new back-link key cited one of them as precedent. `SessionsBackLink` is `← セキュリティ センターへ戻る` (arrow, destination, へ戻る); `SecurityBackLink` is `トップへ戻る` (no arrow); `ErrorPageBackLink` is `サインインに戻る` (no arrow, に戻る not へ戻る). **Three keys, three constructions, one concept** — so there is no register for a fourth key to conform to, which is why G1's proposed expansion of `← コンソール` was refused rather than accepted on consistency grounds. Catalog-wide question, not any one screen's: pick the construction, write it down where a new key's author will see it, and bring the three into line. **210 keys** total, so this is the cheap end of a vocabulary audit and a good place to start one |
| after screen 1 | patch | **The audit viewer's permission error tells the wrong user to do the wrong thing.** `pages/operator/audit.rs:80` renders `権限がありません。再度サインインしてください。` — "you do not have permission; please sign in again" — which **conflates 401 and 403**: an operator with a valid session and an insufficient role is told to re-authenticate, and doing so will return them to the same refusal. The same string is hardcoded in `operator/clients.rs` and `operator/audit_chain.rs`, so it is three screens, and §5.3 screen 1 **wraps it faithfully rather than fixing it** (the English must say what the Japanese says, and changing both at once inside a localisation cut is how a wording change gets smuggled past review). Needs the two cases separated — which first needs checking what those three screens' fetch paths actually distinguish, since a view that cannot tell 401 from 403 cannot word them differently. Bears directly on *"for users not to be confused or misunderstand"* |
| after screen 1 | — | **Standing evidence policy, changed 2026-11-11: the HTTP response is `exercised`; the mounted DOM is not.** I had been writing *"browser-side anything is `observed` or `unknown`, never `exercised`"* into every handoff on the grounds that `trunk` will not install here. **Too broad, and screen 1 demonstrated it**: the Leptos shell is server-rendered, so `<html lang>`, `<title>`, the CSP header, status codes, redirects and every response header are reachable over real HTTP through the real handler with **no WASM bundle and no browser** — `wrangler dev --local` plus `curl` is enough. Only what needs the bundle to mount stays out of reach, which is the CSR component's own rendered strings. **With the evidence rule attached**: screen 1's live `curl` transcript was quoted in the report body while the evidence directory held eight logs and not that one, and §10's own rule is that a transcribed summary is not evidence — the rule exists because **review cannot tell a real transcript from a typed one**, which is how a tag came to be signed on slice 1's false parity claim. So the term is held at `observed` until the redirected log lands. Fold the new line into `rfcs/handoffs/TEMPLATE.md` §11 so every future dispatch inherits it rather than re-deriving it |
| after screen 1 | patch | **`backend::i18n::locale_str` duplicates `core::i18n::Locale::bcp47()` byte for byte** — two exhaustive `match`es over the same two variants, each with its own tests. Found at screen 1 review. Nothing is broken: both are exhaustive, so §5.5's new variant is a compile error in both. `locale_str` should delegate to `bcp47()`. **Recorded mainly because my own handoff's F6 told the implementer *"use `locale_str`; do not write a second mapping"* while a second mapping already existed** — the fourth time a dispatch of mine has described a state the tree did not hold, and the memory rule for it exists already |
| after 0.98.0 | patch | **`route-contracts.md`'s Role column cannot express the boundary RFC 184 just created.** `:101` (`POST …/audit/chain/verify`, callable by **every** role including `ReadOnly`) and `:102` (`POST …/audit/chain/acknowledge`, which `ReadOnly` **cannot** call) both read **"System admin"**. The column that should carry the permission boundary records the same value for a route everyone can call and one the weakest role cannot. **Same file and same class as the audit-kind column's 15-of-42 row**: a documented column whose claims nothing checks — and a gate for this one would have to read `policy.rs`'s matrix, which is a cheap, mechanical comparison. Pair the two cycles |
| after 0.98.0 | patch | **Acknowledging a tamper alarm records no reason.** `AdminAuditChainAlarmAcknowledged` carries the acknowledged run's `run_at` and `first_mismatch_seq` — but not a word about *why* a human decided a detected hash-chain mismatch had been dealt with, which is the most consequential assertion anyone makes in this subsystem. **Not a defect**: my own handoff never asked for one, and the implementation matched what was asked. An addition — a required free-text justification on the acknowledge form, carried into the audit detail — and worth doing while the subsystem is fresh |
| after 0.98.0 | patch | **Two additions to the chain-status screen, paired on purpose.** (1) **`clean_walk_refused_at` has no console reader.** RFC 184 round 2 stamps it durably and logs it at error level, and the operator path also writes it into the append-only audit log — but `AuditChainStatus`/`read_status` and the component are untouched, because the round-2 handoff's own report-and-stop boundary was *"changing what the UI reads as the alarm"* and the implementer correctly stopped there. A refused clean walk is **the wholesale-rewrite signature**, and the console is its natural reader. (2) **Acknowledgement records no reason** — a human asserting a detected hash-chain mismatch has been dealt with, with no justification captured; my own handoff never asked for one. **Paired because both are additions to the same screen**, which cannot be rendered locally while `trunk` is uninstallable and the browser extension is unconnected — one pass buys one verification attempt instead of two |
| needs the owner's decision | — | **New evidence on a decision you just made: the policy table already treats "verify" as more than viewing — for the *other* subsystem.** Found 2026-11-11 while writing RFC 184's handoff, after the RFC was accepted. `policy.rs:20-31`'s matrix gives **`VerifyBucketSafety` to `Security | Operations | Super`, not `ReadOnly`** — so a safety-bucket verification is already gated above viewing, while the audit-chain verification, structurally the same act with a destructive side effect (RFC 184 §2), is open to every role. RFC 184 §5.5 recommended leaving `ViewConsole` on the chain-verify route and the owner accepted that; **I am not re-opening it unilaterally**, and RFC 184 §3.1/§3.2 make the button safe regardless of who presses it. But the inconsistency is now on the record rather than in my head: once stickiness lands, is `ViewConsole` still the right gate for triggering a full re-walk, given the project's own precedent one row above it in the same table? Cheap either way; the answer only changes a match arm and its doc row |
| after RFC 131 §0 slices 1–2 | minor | **RFC 166 §3 census** — re-scope at dispatch: it was written to count caller-less core services and frontend views, and has since collected the two caller-less `tenant_detail::{suspend,restore}` routes (**a registered route no caller invokes** — neither E4 nor E5 can see that shape), the dead `tenant_admin/invitations.rs` module, `admin::safety_page` and `tokens.rs`'s `list_page`/`created_page` family, and a core doc comment claiming a service hands a report to a view nothing calls. Four shapes, not one. **Distinct from RFC 171 §3 Q1 and not to be merged with it** — this row asks whether a definition has a caller; that one asks whether a matched variant has a producer Re-keyed from `after 0.93.0` 2026-11-07, RFC 181 §7; level is minor by default unless a patch argument is made at dispatch |
| after RFC 131 §0 slices 1–2 | minor | **RFC 163** — the duplicate-route test's needle, plus a non-zero-count assertion Re-keyed from `after 0.93.0` 2026-11-07, RFC 181 §7; level is minor by default unless a patch argument is made at dispatch |
| after RFC 131 §0 slices 1–2 | minor | **Kani trial on RFC 183's own two obligations, and `verification/`'s fate — one decision, not two.** RFC 183 shipped "prefer Kani" as *reasoning*, not a result: the install was refused by the implementer's sandbox policy, so nothing comparative was measured. This row either confirms it or kills it. **Scope is fixed by the owner's own instruction, 2026-11-10** — *"Too wide range will cost insanely. It should start from minimal and be optimized every time"* — so this row may not grow: **the same two obligations** (`offset + 3 < 20`, `bin_code < 2^31`) on the same five lines, via `#[kani::proof]` + `kani::any()` — ordinary Rust, no second copy, so **no drift check and no manual-re-run discipline**, which is the entire cost RFC 183 rejected Verus for. **The open question to answer with a number, not a prediction**: whether the harness must factor the truncation step into its own `#[cfg(kani)]`-gated fn to keep the model checker out of `hmac::Hmac<Sha1>`'s internals — RFC 183 §4 Q3 flagged this and had no measured state-space cost. If it must, that is new code in `crates/core`, which RFC 183 §2 barred for the pilot and which this row must weigh openly. **Either outcome deletes `verification/` and `drift-scan.sh`'s 85-line RFC 183 section**: Kani replaces them, or mechanised proof is rejected for this class and they have no owner — the RFC stays as the record either way. **Carries review finding A** (the gate cannot notice a deleted `ensures`, because it compares only the marked region) — bundled here deliberately rather than shipped as a two-line hardening of a file we may delete; `0.96.0` therefore ships that hole knowingly, severity low. **Also carries Q4**, still unanswered: does `verus!{}`/`vstd` compile for `wasm32-unknown-unknown` under the *normal* toolchain — moot if Kani wins, decisive if anyone ever revisits in-production annotation. Level minor by default unless a patch argument is made at dispatch |
| after RFC 131 §0 slices 1–2 | minor | **RFC 131 §0 slices 3–6** — safety, alerts, cost, config Re-keyed from `0.94.0` 2026-11-07, RFC 181 §7 |
| **0.111.0 — SHIPPED 2026-12-08** | **minor** | **✅ RELEASED 2026-12-08, owner-authorized.** Three advisories closed by version (`serde_json` 1.0.157, `pin-project-lite` 0.2.19); RUSTSEC-2026-0620 mitigated by pinning `curve25519-dalek` to `serial`. All five RFC 8032 §7.1 vectors pinned — Ed25519 had only round-trip tests. CHANGELOG split: 78,024 → 41,880 B. |
| **0.112.0, before its own CHANGELOG entry** | patch | **The ROADMAP archive landed in 0.111.0 (482,377 → 109,751 B); the condensing did not, and the file is still 2.7× its ~40 KB budget.** 69 live rows, **61 over** the 400 B ceiling, plus 33 "after `<shipped>`" rows to relabel. Judgement work on 69 distinct items. Both ROADMAP gates stay informational until it lands. |
| **0.112.0, slice 1 with the condensing** | patch | **The plan cannot say what is outstanding: of 26 accepted RFCs, 4 are absent from this file — RFC 164 is genuinely unscheduled, 173 and 175 are dispatched but misfiled in `accepted/`, and 188's own status line still reads "Not yet dispatched" for work that shipped in 0.108.0/0.109.0.** Row 164, refile three, correct 188. Scope §1. |
| **0.112.0, slice 3** | patch | **3 of 85 doc pages record when they were last checked, while 64 name a specific version and only 5 name one at or above 0.107.0 — so "does it reflect the latest situation?" is unanswerable for 82 pages.** Add a reviewed-against stamp, a coverage check (ungated on arrival), and fix the 5 navigation titles that freeze a version. Scope §3. |
| **0.113.0 — THE DOCUMENTATION CUT, RFC first, mine to write** | minor | **CHANGELOG.md is doing two jobs: 40% of its sectioned bytes are release evidence, not change description, and 1,013 `###` headings carry 367 distinct labels where Keep a Changelog names six.** Needs a git-tracked home for the evidence, so it is a rubric change. Then the 85-page audit. Scope §2. |
| **0.112.0, rides the tenancy cut** | patch | **`rustsec/audit-check` opens an issue per advisory and never closes one, so the tracker only grows: at the 0.111.0 cut three of five open issues described finished work — #13 (`url`) stale since 0.110.0, #16/#17 (`serde_json`) fixed in 0.111.0.** Add the rule to `docs/src/expert/contributing.md`'s release rubric. |
| **0.112.0, rides the tenancy cut** | patch | **The bundle's code-versus-version split needs two *pushes*, not two commits, and `contributing.md` does not say so — 0.111.0 lost the attribution because both commits went in one push and a `push` event builds only the tip.** Add it to the bundle rule beside the existing "measured at the release commit, after the version bump" line. |
| **0.112.0 or first cut with room** | patch | **F-4 re-derived: the route-contract table's Audit-kind column has 19 wrong cells, not 15, and the mapping must be read from each handler — a fuzzy match guessed 2 of 3 sampled rows wrong.** Method, counts (62 doc tokens vs 80 variants) and the gate design: `.git-exclude/reviewed/f4-re-derived-the-doc-is-19-cells-wrong-and-guessing-is-the-wrong-method.md`. Also: the column is single-valued where handlers write success **and** failure kinds. |
| **0.112.0 or later — RFC first, mine to write** | minor | **`ed25519-dalek` 2 → 3 is the real fix for RUSTSEC-2026-0620, and it is a nine-crate migration, not a bump:** `signature`, `pkcs8`, `der`, `spki` and the workspace's `sha2`/`digest` all move, so it reaches the ADR-010 hash chain, TOTP, PKCE and WebAuthn. Needs a designed evidence bar. Scope §2d. |
| **0.112.0 — THE TENANCY CUT** | minor | **The console the owner said "Finish it" about is still unfinished, and 0.111.0 is the second cut not advancing it; a third would be drift.** Slice 2 (tenant detail, still four links) carries **D1** — explicit `ViewTenancy` on the six tenancy-console read routes, which gate on authentication alone. Slice 3: the overview counters per D4/D5. |

**Scheduling rule, after getting it wrong (2026-11-01):** patch work is listed **against the minor it follows**, never against a reserved patch number. A row reading `0.90.x` carried **RFC 165 §3** into a release that never happened — the sequence went 0.90.0 → 0.91.0 — and the work slipped two releases silently. `contributing.md` already says patch numbers are assigned at each cut, not reserved; the table was contradicting it.

**Not in this sequence, and said rather than omitted:** **RFC 133 half B needs
no decision** — it is parked behind 1.0, which is not declared, not scoped and
not dated, and §15's new datum states in its own words that it changes nothing
in the schedule. Carrying it as *"awaiting an owner decision"* was the
architect's error, corrected 2026-10-31. **RFC 151's open question is answered**
(§6, 2026-10-31): the rule stands, and its back-fill is **eight P0/P1 RFCs in
`done/` with no evidence term** — the architect's own work, not release-bound,
and RFC 151 stays in `accepted/` until they are done. RFC 158 §5.5's two items, RFC 166's census
stage, the `/admin/tenancy/*` half of RFC 161's condition, and RFCs 110a, 112,
119–124 and 144 are likewise unscheduled.


- **Security-critical assurance track (RFCs 116–124).** RFC 116 shipped in
  v0.81.0 (`rfcs/done/`), with two carve-outs deferred: secret-newtype
  adoption at the remaining credential call sites, and `ports::repo`, which
  RFC 116 never reached — it remains entirely `&str` and un-scoped, and is
  folded into RFC 119. Source:
  architect instruction `security-critical-assurance-strategy-v0.80.2.md`;
  codebase audit at `docs/src/expert/security-assurance-audit-v0.80.2.md`.
  Sequencing (one RFC per release step; full host-side suite is the gate
  between steps):
  1. **RFC 116** — newtypes + secret types baseline (`TenantId`, `UserId`,
     `ClientId`, `SessionId`, `FamilyId`, `Jti`, `ChallengeHandle`,
     `RawSecret`/`HashedSecret`/`RedactedSecret`). Everything below
     consumes these.
  2. **RFC 117** — authorization-code exchange typestate pipeline +
     challenge-store state-machine contract test.
  3. **RFC 118** — refresh-family pure reference model + lockstep
     generated conformance harness (ADR-011 invariants as executable
     spec).
  4. **RFC 119** — tenant-scoped repository APIs + explicit
     `SystemScope` surface + cross-tenant denial matrix.
  5. **RFC 120** — `Permission` sealing + authz deny-by-default /
     monotonicity / lattice property tests (test phase may ship with
     RFC 118).
  6. **RFC 121** — shared state-machine harness extended to sessions,
     all challenge kinds, membership-vs-access sequences.
  7. **RFC 122** — fuzz expansion: 7 targets over redirect-URI, token
     body, magic-link input, JWKS, authorize query, PKCE differential,
     locale negotiation.
  8. **RFC 123** — `Audited<T>` wrapper + route↔EventKind coverage
     test + payload redaction property.
  9. **RFC 124** — time-boxed Kani + TLA+ pilot (Category C; report
     with adopt-narrowly / defer / reject verdict; nothing depends on
     it).
  Category D (recorded, no RFC): broad Verus, Flux-as-default,
  UI typestate, policy-engine migration — per strategy §12.
  **Verus became locally available 2026-11-09** (`0.2026.07.27.31579f0`,
  owner-installed, upgrade intended) and the owner then agreed to move it
  out of Category D **in the narrow-pilot shape only** — see
  **RFC 183**, one function, five days, comparative verdict.
  **Broad Verus stays Category D**; strategy §12 is not reopened.
  RFC 124 remains a separate **Kani + TLA+** pilot that names Verus as out
  of scope, and is blocked on RFC 120, not on tooling.
  **Superseded as the home of this position, 2026-11-14: see
  [ADR-019](../docs/src/expert/adr/019-formal-verification-position.md).**
  This note called RFC 183 `proposed` for four releases after it shipped
  with a **reject** verdict — which is what a durable position rots into
  when it lives in planning prose. ADR-019 **contains** the stance rather
  than citing it, and this bullet is now a pointer, not the record.

- 📅 **v0.75.0+ — RFC 110a (Rate limit summary, env-blocked).**
  KV-backed bucket enumeration across the brute-force and
  token-endpoint rate-limit pools. The `RateLimitStatus` struct,
  `Option<RateLimitStatus>` field, and "— (RFC 110a deferred)"
  placeholder are already in place — landing 110a is wiring the
  worker-side KV reads (wasm32-only).

- ⏸ **RFC 112 — Worker auth macro batch (environment-blocked).**
  Mechanical RFC 100 macro adoption across remaining admin handlers
  (~800 LOC reduction). Sandbox where v0.66.0–v0.74.0 were prepared
  cannot install rustup + wasm32 target. Ships once an
  environment with worker compile-verify is available.

- **Internationalization (i18n) track.** **Status:
  infrastructure shipped in v0.36.0 (ADR-013); migration
  partial.** cesauth's user-facing UI was language-mixed
  without negotiation pre-v0.36.0: the end-user TOTP /
  Security Center / login surfaces carried hardcoded Japanese
  strings (e.g., "TOTP を有効にしました。", "二段階認証 (TOTP)",
  the wrong-code re-render error
  "入力されたコードが一致しませんでした。…"), the admin console
  carried hardcoded English, and machine-emitted error bodies
  were English. There was no `Accept-Language` handling, no
  locale negotiation, no message catalog, no fallback chain.
  The v0.31.0 flash module carried a TODO at
  `crates/worker/src/flash.rs:215` ("Translations are out of
  scope for v0.31.0; future i18n would replace this lookup
  with one keyed by Accept-Language") — this track is the
  payment of that debt.

  Phasing is open; the track may run in parallel with feature
  work because the surface area is small and discrete:

  - **i18n-1** ✅ — message-catalog infrastructure shipped
    in v0.36.0 (ADR-013 Accepted). `cesauth_core::i18n`
    module: closed `Locale` enum (Ja, En), closed
    `MessageKey` enum (22 variants in v0.36.0), `lookup`
    function with compile-time exhaustive coverage of both
    axes (adding a key without a translation in every locale
    is a build error), RFC 7231 §5.3.5 q-value-aware
    `parse_accept_language` parser. `cesauth_worker::i18n::
    resolve_locale(&Request)` is the per-request
    negotiation entrypoint. Migration pattern: each call
    site adds a `_for(..., locale)` variant alongside the
    existing function; the plain function becomes a
    default-locale shorthand so existing callers continue
    to work unchanged. **20 unit tests** in
    `cesauth_core::i18n::tests`: locale parsing
    (case-insensitive, region-stripping, unknown returns
    None), Accept-Language parsing edge cases (empty,
    q-value priority, q=0 dropped per RFC 7231, wildcard,
    malformed q treated as 1.0 lenient, all-unsupported
    falls through, tie-breaking in document order,
    browser-typical headers), catalog completeness (every
    key resolves to nonempty in every locale, no two keys
    share text within a locale).
  - **i18n-2** 🚧 partial through v0.39.0 — surfaces migrated
    to date: flash banners (5 keys, v0.36.0),
    `/me/security/sessions` chrome (16 keys, v0.36.0), TOTP
    enroll wrong-code error (1 key, v0.36.0), **login page**
    (10 keys, v0.39.0), **TOTP enroll page** (11 keys,
    v0.39.0), **TOTP verify page** (12 keys including new
    `TotpVerifyWrongCode`, v0.39.0), **Security Center
    index** (13 keys, v0.39.0). MessageKey total 22 → 70.
    Catalog completeness tests refactored from hardcoded
    `all_keys` arrays to `for_each_key(closure)` — adding a
    new variant without adding it to the iterator is now a
    build error, not a missed-test silent gap. New
    `cesauth_ui::js_string_literal` helper introduced for
    safe interpolation of catalog strings into inline
    `<script>` blocks (login page passkey-failed JS error
    message); 8 dedicated tests for the helper covering
    UTF-8 multi-byte passthrough, `</script>` defense,
    control-char `\uXXXX` fallback. Disabled-state
    Security Center TOTP rendering goes through the
    catalog; **enabled-state + recovery-codes status row
    intentionally still hardcoded JA** pending v0.39.1+
    (recovery messages need pluralization — ADR-013 §Q4).
    `PrimaryAuthMethod::label()` independently localized
    (used by admin console too) — separable thread, not
    in v0.39.0 scope. Remaining for v0.39.1+: TOTP
    recovery codes display, TOTP disable confirm, magic
    link request + sent, error pages,
    `PrimaryAuthMethod::label`, Security Center
    enabled-state recovery-codes row.

  - **i18n-3** — additional locales added on demand. Pull
    requests welcome.

  - **i18n-4** — RFC 5646 / IETF-BCP-47 language tag
    parsing edge cases (script subtags like `zh-Hant`,
    region subtags like `pt-BR`). Defer until i18n-2 ships
    and real demand surfaces.

  Acceptance for i18n-1 + i18n-2 (the MVP): every
  user-visible string in the v0.33.0+ end-user surfaces
  comes through a `MessageKey` lookup; tests pin the table
  shape; both `ja` and `en` resolve every key. No
  template-side hardcoded prose surviving in the
  end-user templates after the migration.

- **Real mail provider for Magic Link delivery.** The current
  `dev-delivery` audit line containing the plaintext OTP must be
  replaced with a transactional mail HTTP call keyed by
  `MAGIC_LINK_MAIL_API_KEY` before any production deployment.
  (Release gate — see [Security → Pre-production release gates](docs/src/expert/security.md).)

  **Implementation choice (chosen 2026-04)**: use `wasm-smtp v0.6`
  with the `wasm-smtp-cloudflare` adapter. Both crates released
  in 2026-04. The integration point is
  `cesauth-worker/src/routes/magic_link/request.rs` (the
  `dev-delivery` line at line ~157 — the audit-write that today
  carries the plaintext OTP must split into (a) an audit-write
  with handle only, and (b) a `wasm-smtp` send call). Operator
  config flows through `wrangler.toml` `[vars]` for the SMTP
  endpoint + `[secrets]` for credentials. Scope: ~1 release,
  most of it operator-doc work in `docs/src/deployment/`.

- **Discoverable-credential (resident-key) WebAuthn flows.**
  Currently cesauth requires the user to start from an identifier;
  resident keys would allow true username-less login.

- **`prompt=consent` with a real consent screen.** Requires a
  consent-record table, consent-screen UI template, and handler
  wiring. Until then the value is rejected with `invalid_request`.

- **Conditional UI for WebAuthn** (`mediation: "conditional"`) —
  autofill-assisted sign-in.

- **Admin Console hot-path counters (0.3.2).** The Cost Dashboard
  reads `counter:workers:requests:YYYY-MM-DD` and
  `counter:turnstile:{verified,rejected}:YYYY-MM-DD` but nothing
  writes them yet, so fresh deployments report zero for Workers and
  Turnstile. The missing piece is a per-request KV increment, and the
  open design question is at what granularity to count:
    - every fetch (including 404s and preflight)?
    - only requests that land on a real handler?
    - by HTTP method / response class?
  The answer shapes what operators see in the dashboard, and the
  spec is silent on it — defer until the counting policy is settled.
  A related open question: how to handle the read-modify-write race
  (KV has no atomic increment; concurrent requests will lose
  increments). Likely acceptable for a "proxy" metric, but worth
  recording explicitly.

- **Data migration tooling (server-to-server moves) — Phase 4:
  polish (shipped in 0.22.0).** All four phases of ADR-005 are
  now shipped; the data-migration tooling is feature-complete
  for the design's scope. Phasing summary:

  - **0.19.0** — design + foundation (ADR-005, library value
    types, CLI skeleton).
  - **0.20.0** — real export + verify, the source side.
  - **0.21.0** — real import, the destination side; ADR-005
    graduated to Accepted.
  - **0.22.0** (this release) — polish: `--tenant <id>`
    filter on `export` (with `TenantScope::Global` vs
    `OwnColumn` per-table classification + manifest scope
    record), `cesauth-migrate refresh-staging` single-command
    combinator (export + redaction + import in one
    invocation, opinionated for single-operator runs, `--yes`
    for unattended use), email-uniqueness-within-tenant
    invariant check (redaction-aware, case-insensitive,
    `users.email` `COLLATE NOCASE`-matching), per-row import
    progress via `ProgressSink` decorator. 379 tests pass
    (+21 over v0.21.0).

  **Deferred to post-1.0 polish** — these were originally on
  the v0.22.0 list but are reclassified because they don't
  change the design and don't have known operator demand:

  - **Resume on interruption** — checkpoint-file format is
    real new design surface. The current Ctrl-C-then-restart-
    from-zero workflow is acceptable for the dump sizes the
    tool targets.
  - **Native Cloudflare HTTP API client** — wrangler shell-out
    works. A native client would avoid subprocess spawn costs
    and the wrangler dependency, but it adds a non-trivial
    HTTP auth surface to the binary.
  - **Custom invariant registration via CLI** — the library
    accepts a slice of `InvariantCheckFn` already; the CLI
    just hardcodes `default_invariant_checks()`. When an
    operator hits a case the defaults miss, the surface to
    expose this is straightforward.

- **Domain-metric observability.** Cloudflare Analytics
  already covers HTTP-level metrics (request rate, error
  rate, p50/p95/p99 latency). The gap is **domain-specific**
  counters: `auth_attempts_total{result, method}`,
  `tokens_issued_total{kind}`, `webauthn_ceremony_failures_total{stage}`.
  Architecturally, Prometheus pull is a poor fit for
  Workers (stateless, horizontally scaled — `/metrics` would
  return single-instance values). The native path is to
  emit metric events through the existing `log.rs`
  channel and aggregate downstream via Logpush →
  ClickHouse / BigQuery / Datadog, **or** use the
  Cloudflare `cloudflare:analytics-engine` binding which
  is purpose-built for this. Target slot: any maintenance
  window once the operator-facing dashboarding requirement
  becomes concrete.

- **Login → tenant resolution.** Today `users.email` is globally
  unique. Multi-tenant login flows need either
  tenant-scoped email uniqueness (schema change) or a tenant-picker
  step in the login flow. Spec §6.1 mentions tenant-scoped auth
  policies; the precise UX is open. Tracked here so the change is
  not made silently.

- **External IdP federation.** `AccountType::ExternalFederatedUser`
  is reserved in 0.5.0 but no IdP wiring exists. SAML / OIDC
  federation surface; specific protocols TBD.

### Later

- **`prompt=select_account`.** Requires multi-session / account-picker
  UX. Rejected today.

- **Full FIDO attestation verification** (`packed`, `tpm`,
  `android-key`, `android-safetynet`, `fido-u2f`, `apple`).
  Requires a FIDO Metadata Service (MDS) implementation and a CA
  trust store. Useful if a deployment needs AAGUID-gated access
  control.

- **Device Authorization Grant** (RFC 8628) for CLI / smart-TV
  clients.

- **Dynamic Client Registration** (RFC 7591 / 7592) if multi-tenant
  deployments become a target.

- **Request Objects** (`request` / `request_uri` parameters, JAR).

- **Pushed Authorization Requests** (RFC 9126 PAR).

- **Rate-limit bucket tuning** based on production telemetry.

- **FIDO Alliance conformance certification.** Costs real money and
  assumes full attestation support is already in.

- **OIDC `client_secret` brute-force lockout (per-client).**
  Per-client failure tracking on `oidc_clients` for
  `client_secret_basic` / `client_secret_post` authentication
  failures at `/oauth/token`. **Trigger condition for adoption**:
  production telemetry shows non-trivial volume of failed
  `client_secret` attempts against existing clients. As of
  v0.23.0 (the canonical release), the prior v0.23.0-withdrawn
  attempt assumed user-account lockout, which is inapplicable
  to cesauth's password-less authentication model — Magic Link
  and WebAuthn are the only credential paths and both have
  cryptographic brute-force resistance. Per-client lockout
  would have a different data model (lockout state on
  `oidc_clients`, no per-tenant policy override since clients
  are tenant-scoped, no Magic Link/WebAuthn interaction). A
  future ADR (probably -010) would re-design from the
  per-client angle if the threat materializes. The withdrawn
  artifact (`cesauth-0.23.0-account-lockout-withdrawn.tar.gz`)
  is preserved for reference; ADR-006 number is not reused.

- **CSP without `'unsafe-inline'` (nonces or template
  refactor).** ADR-007 §Q3 documents the v0.23.0 limitation:
  cesauth's HTML templates embed `<style>` and `<script>`
  inline, requiring per-route CSPs to use `'unsafe-inline'`.
  Two paths to remove this: extract inline content to
  same-origin files, or generate per-request nonces and
  attach them to every inline block. The latter is the
  modern best practice. Either path is real refactor work
  (templates module + every render path); track separately
  from the security headers shipped in v0.23.0.

- **Cesauth-specific attack surface review.** A periodic
  audit (ideally before each major milestone, and at minimum
  before any 1.0 release) of cesauth-specific attack
  surfaces. Initial 2026 review identified the following as
  worth examining; this list is not exhaustive and the
  reviewer should look broader:
  - **Open redirect via OAuth `redirect_uri` matcher**: the
    matcher implementation should be exercised with proptest-
    generated adversarial URI pairs. (Already on roadmap as
    "Property-based tests".)
  - **JWT alg confusion attack**: confirm the verifier
    rejects `alg: none`, and never verifies `alg: HS256`
    against a public key.
  - **Confused deputy in tenant scoping**: tenant A's admin
    operating tenant B's resources via global `/api/v1/...`
    routes. (Already on roadmap as "`check_permission`
    integration".)
  - **Subdomain takeover**: if a deployment surfaces
    tenants on `<slug>.example.com`, retired tenants must
    have DNS reclaimed.
  - **PKCE enforcement**: confirm public clients are
    rejected without PKCE.
  - **Cookie security**: SameSite, Secure, HttpOnly attrs
    on every cookie; Path scope; rotation on session id.
  - **Timing side-channels** in token comparison and
    secret verification (constant-time comparison
    everywhere).
  - **Open registration paths**: anonymous trial creation
    rate limit, abuse vectors.

  **Maintainer TODO**: schedule the next review by 2026-Q4
  or before v0.30.0, whichever is sooner. Outcomes either
  feed into the security-track minor releases or become
  individual hardening releases.

---

## Explicitly out of scope

The following are not planned for any future release. If a deployment
needs one of these, cesauth is the wrong choice.

- **Password-based authentication.** No password-hash table, no
  "forgot password" flow, no password reset endpoint. Magic Link
  and passkey cover the equivalent UX without the password's
  problems.

- **SAML 2.0**, **WS-Federation**, **OAuth 1.0**. Out of scope in
  both directions (not as IdP, not as consumer).

- **LDAP directory integration.** Not blocked on LDAP specifically;
  blocked on the entire concept of federating identity from an
  external directory. cesauth is a primary identity source.

<!-- "Management GUI" was removed from this list on 2026-09-09: the owner
     ruled the operator console a FIRST-CLASS product surface. The line had
     said the admin surface is an API and a dashboard was the integrator's
     problem. That was false since v0.3.0, and RFC 012 had already corrected
     the identical claim in the README — leaving this list asserting the
     opposite of a correction the project had already made. The console
     programme is RFC 131 (rfcs/accepted/131-mockup-adoption-strategy.md);
     its four new screen groups are roadmap work, not a side investment. -->

- **Implicit flow** / **hybrid flow**. Deprecated by OAuth 2.1 for
  good reasons.

- **Docker / container-based production deployment.** cesauth
  targets the Cloudflare Workers runtime (V8 isolate, wasm32
  + the `cf::*` API surface, Durable Objects, R2, D1). None of
  these are available inside a generic container. Production
  deployment is `wrangler deploy`; local development is
  `wrangler dev`. A "build environment" container (containing
  `cargo` (pinned by `rust-toolchain.toml`), `wrangler`, `node`) for developer onboarding
  would be a pure ergonomics win, but is not on the roadmap —
  the supported install paths in `docs/src/beginner/prerequisites.md`
  cover the same ground.

- **Prometheus `/metrics` endpoint.** Architecturally a poor
  fit for Workers' stateless / horizontally-scaled execution
  model — a scrape would return single-instance values that
  don't aggregate. See "Domain-metric observability" in
  Planned for the alternative path (Logpush + downstream
  aggregation, or `cloudflare:analytics-engine`).

- **A generic `KeyValueStore` trait.** See [Storage responsibilities](docs/src/expert/storage.md)
  for the reasoning.

- **`mod.rs` module files.** See [Crate layout](docs/src/expert/crate-layout.md).

---

## How to propose changes

Open an issue describing the use case. If it aligns with cesauth's
scope, we'll discuss the design tradeoffs before code. A formal
`CONTRIBUTING.md` is planned but not yet written.
