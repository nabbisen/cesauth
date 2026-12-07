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
| ~~0.89.4~~ | patch | ✅ **shipped 2026-10-31** — RFC 161 §9(a) + RFC 167 slice 1. Took two cycles: the first "Deploy it" list followed an order the architect specified that told readers to `wrangler deploy` before migrations |
| ~~0.89.5~~ | patch | ✅ **shipped 2026-10-31** — RFC 167 slice 2 + RFC 028's CHANGELOG half. `docs/src/deployment/first-production-deploy.md`, one ordered pass from an empty Cloudflare account to a tenant completing an OIDC flow, placed first under `# Deployment`. Took two cycles: the spine in `README.md` was still missing `production.md` Step 3 (seed the signing key), which three readings passed over and the **local rehearsal** caught by reproducing `/jwks.json` serving `{"keys":[]}`. The *"blocked on an owner decision"* condition this row carried was the architect's own over-specification: a real account is needed for six commands, not for the page, so the evidence term splits per step — sequence `exercised`, the six remote-only commands `reviewed` and named. CHANGELOG 318 KB → 42 KB |
| ~~0.90.0~~ | **minor** | ✅ **shipped 2026-10-31** — RFC 152 half B, in two stages. Stage 1: **34** admin `POST` routes across 23 files gained `csrf::verify`, the 21 server-rendered forms gained a token, every re-render mints a fresh one, and **E6** fails the build if a row claiming `required` stops being true. Stage 2: `GET /admin/login` validated nothing and set the session cookie anyway — it now validates, sets nothing, and renders a confirmation page naming the identity the operator is about to assume; a new `POST /admin/login` verifies a CSRF token before the cookie exists. **Found in review and not fixed here: nine operator-console rows make the same `required` claim with no check** — RFC 152 half C |
| ~~0.91.0~~ | **minor** | ✅ **shipped 2026-10-31** — RFC 152 half C, in two cycles. **Seven** operator-console rows, not the nine first reported: three browser forms got the double-submit token (including **`POST /admin/console/tokens`, which mints an admin token**), five JSON endpoints now **reject a cookie entirely** via a new header-only resolver, and two needed only an honest cell. **E6 checks the control each cell names, repo-wide, and has a census** — unrecognised cell is a hard failure, 0 unclassified. `safety.rs::verify` was reclassified mid-cycle against the dispatch, correctly: the form it would have redirected to exists in no live path. **Found in review, not fixed: 29 rows document a control that is not the one protecting them** — RFC 152 half D |
| ~~0.91.1~~ | patch | ✅ **shipped 2026-11-01** — **RFC 169**: the book did not contain **11 of its own 80 pages**, including the route-contract table every route gate reads, `contributing.md`, and **ADR-016/017/018**, so the ADR index stopped at 015. Nine are in the book, two are declared out with reasons, and two checks in `drift-scan.sh` fail when a page leaves the book or an in-book link stops resolving. The check's first run found `data-model.md` pointing at a plural `adrs/` directory that never existed |
| ~~0.91.2~~ | patch | ✅ **shipped 2026-11-03** — **RFC 164** (167 `rfcs/` links checked on every push; 20 were broken, **six having rotted in since the audit six days earlier** while the sweep was being run by hand), **RFC 168** (tags reconciled against CHANGELOG entries both directions, 140 vs 138, with the historical exemption corrected from a claimed six and a listed five to the computed **ten**) and **RFC 165 §3** (four exemption lists staleness-checked — **none was stale**). **The new checks could not have run in CI**: no workflow fetched tags, so `drift-scan.yml` gained `fetch-depth: 0`. **No RFC closed** — §3b, the level backstop and §4 are each a named remainder |
| ~~0.94.0~~ | **minor** | ✅ **shipped 2026-11-09, `037cd8d`, reviewed and accepted** — **its first run on a real release commit correctly read `0.94.0` as a minor over `0.93.0`** — **RFC 168 §3.2's level backstop + the URL-set diff. DISPATCHED 2026-11-08.** **Corrections to this row's own earlier text, both mine**: (1) it is **one** unbuilt check, not three — §3's item 1 shipped with RFC 164 in `0.91.2` and prints its population every run, and item 3 is a requirement on the others; (2) it needs **no historical exemption** — it compares the in-flight tree against the **previous tag only** and never looks at `0.92.1`–`0.92.7`, so my "must ship with a dated historical exemption" was wrong. **RFC 181 reshapes it**: minor is now the default, so a patch is an argued exception and the backstop is the *mechanical half* of validating that claim. But a check that fires only on an exception rots between them, so the handoff requires it to **compute and report on every run and fail only when a patch claim is contradicted** — architect's refinement, flagged for challenge rather than buried. **§3.2's text says "add" and must be "add or remove"**: `0.92.3` was a patch that **removed** two live URLs, which no addition-only test sees — the one concrete miss that prompted RFC 181. Keys on **method+path (194 pairs)**, not bare path (150), or a removed method on a surviving path is invisible. **Open question the handoff requires answering, not assuming**: `lib.rs` grep gives 194 pairs while `route-contracts-check.sh` says 192 documented — reconcile and report; if it is a real 2-route gap, stop. Evidence bar **costed this time** (`drift-scan.sh` measured at ~1.0 s, so 20 runs + 20 under load is ~50 s — cheap, therefore required), plus the `0.92.2`→`0.92.3` regression proved and all four level shapes exercised. **RETURNED 2026-11-08, implementation report filed at `.git-exclude/review-request/168-level-backstop-report.md`, awaiting review.** Bar delivered in full this time, not reduced: 20/20 idle + 20/20 under load, every output byte-identical. **The 194-vs-192 gap is real**: `route-contracts-check.sh`'s own route regex omits `patch`, so its two `PATCH /api/v1/tenants/...` registrations are never checked against `route-contracts.md` at all — and they are not documented there. Reported, not fixed (different file, out of this handoff's scope). **One number in the handoff itself was wrong**: §7.3's "the pair count goes 152 → 150" is the distinct-*paths* count, not the method+path pair count (196 → 194) — the delta (2 removed) and the regression's pass/fail outcome are unaffected either way, but the absolute figures cited were the wrong count. **Found and fixed before shipping, not after**: `comm`'s two calls needed `LC_ALL=C` to match `level_route_pairs`'s own `LC_ALL=C sort -u` — missing it didn't fail on today's data but did on the `0.92.2`/`0.92.3` regression test, RFC 179 §10.1's identical lesson recurring |
| ~~0.94.0~~ | **minor** | ✅ **shipped 2026-11-09** — ✅ **REVIEWED 2026-11-09, accepted, `a77eae5`** — **the handoff named six sites; they found NINE.** The three extra: `:98`/`:99` (the **documented**-route extraction, uppercase `GET|POST|PUT|DELETE` reading the markdown table — I grepped the lowercase `_async` shape and stopped), `:148`/`:408` (E2's Rendering filter and E3's `server_routes`), and **`:1788`, written as `method != "POST" && method != "PUT" && method != "DELETE"` — a `!=` chain no regex search finds.** Four documented widening passes, the second of which *"found the six plus nothing more, falsely reassuring"* — where I stopped. Unified behind `ROUTE_METHODS` at `:70` plus two derived forms; verified no site omits `patch`. **Both of my inferences confirmed real and refuted as consequential, by measurement**: the E4 chunk builder did fold patch lines onto the preceding GET chunk, but `route_handlers` has one consumer and E4's own census comes from `e4_all_defs()`, and both affected rows are `Rendering: n/a` so E3 never queries them; the terminator does over-run, but **all 194 real pairs diffed old-vs-new gave 0 differences** because both PATCH registrations are single-line so `collecting` is never entered. **They surfaced a new real violation and left it failing**: E6 reports both PATCH routes as not backing their `N/A (bearer)` claim, exit 1, deterministic across 3 runs — reported rather than quieted, per the stop condition. **Architect's decision at review**: added both to `E6_BEARER_LEGACY_EXEMPT` (18 → 20), verified first that both handlers open with `require(ManageTenancy)` → `admin_auth::resolve_or_respond` (cookie-accepting), that this is character-for-character the condition the 18 are listed for, and that no more accurate CSRF cell exists — only two values are in use across all 31 `api_v1` rows. **Invisible, not newly broken**; the finding stays with RFC 152 half C, which now owns twenty rather than eighteen. **The 192/194 discrepancy I raised as an open question is closed: both scripts now say 194** |
| ~~0.93.0~~ | **minor** | ✅ **the hold was released and `0.93.0` shipped 2026-11-08 — see the row below; this row records why the tag waited.** **PREPARED, TAG HELD 2026-11-08** — version bumped, CHANGELOG written, 0.90+0.91 archived, but **not tagged**: both release gates began returning different answers on an unchanged tree (next row), and "drift-scan clean" is a claim the tag message makes. **The first cut under RFC 181's minor-by-default rule.** **Scope, stated because the owner asked whether `0.93.0` had been scoped and it had not — not for this.** The next cut carries **RFC 181** (applied `892071e`, doc-only: the default inversion, `ROADMAP.md` §Versioning policy, `contributing.md` §Choosing the version level, `rfcs/handoffs/TEMPLATE.md`, RFC 168 §4.2 superseded in part) and **RFC 180** once the dev team returns it (R2b finished: ten mockup files, 47 keys triaged against core's 171, the mockup's locale mechanism deleted rather than imported). **Minor** — RFC 181's default, no argument needed; RFC 180 adds module surface regardless. **This is a thin release and deliberately so**: RFC 181 is a policy change worth landing on its own rather than buried under a programme, and nothing else is in flight. `0.93.0` previously named RFC 131 §0 slices 1–2 in this file; those are re-keyed to sequence (RFC 181 §7) and the number is assigned at the cut |
| ~~0.93.0~~ | **minor** | ✅ **shipped 2026-11-08, `df268b2`, reviewed and accepted** — **both release gates turned a match into a miss; `pipefail` + SIGPIPE** (**P1**). **The implementer found two FALSE-PASS sites the architect's own audit said it had looked for and not found, plus a vulnerable form the handoff never considered (`awk` with its own `exit`, 4 piped sites).** The false passes: `drift-scan.sh`'s link-integrity per-file gate (`… || continue` — a match→miss skipped a whole file's link scan with no counter, so a broken link there went unreported), and E7's caller-attribution chain (4 sites — shrinking `$caller` means a variant is never evaluated, and a trait→struct miss reclassifies a method into `no_caller`, which nothing treats as a failure). Verified at review: 20/20 exit 0 for drift-scan (12 idle + 8 under load), route-contracts exit 0 twice with byte-identical output, E7 `156 = 8 + 31 + 117` matching the pre-fix figure. **Not claimed, correctly: whether either false pass ever hid a real violation** — such runs leave no record by construction; routed to its own cycle. Symptom: `drift-scan.sh` returned **1 clean run in 5** on an unchanged tree, with two *different* false failures (`deployment/production.md` reported broken though it exists and is in `SUMMARY.md:88`; tag `0.33.0` reported undocumented though it is at `CHANGELOG-0.31-to-0.40.md:1682`). `route-contracts-check.sh` exits **141 — SIGPIPE — three of three**, dying right after the E6 line, **so E7's census has not actually run since the load rose.** **Mechanism proven, not guessed**: both scripts open `set -euo pipefail`, and `printf '%s\n' "$list" | grep -Fxq "$needle"` makes `grep` exit on first match, SIGPIPE the `printf`, and `pipefail` hand the *pipeline* status 141 — so **a match becomes a miss**. Minimal repro: 200,000-line list, needle first, **found 0 times out of 40**. At 148 entries the list fits the 64 KiB pipe buffer and usually works, which is why these gates were green all week and flapped only at load average **134** (unrelated builds from other projects on this machine). **So the gates have been partly luck.** Scope is smaller than the raw counts suggest — `grep -q <<< "$var"` and `grep -qE … "$file"` forms are already safe and must not be touched; only a **pipe** into `grep -*q` or `head` is vulnerable. Fix is mechanical (here-string instead of pipe), **but the polarity audit is not**: SIGPIPE fires only on a match, so the error is always match→miss, which is a **false violation** for *"is this documented?"* and a **false PASS** for *"does a forbidden pattern appear?"*. I sampled and found no false-pass site **and am not claiming there is none** — the handoff requires a per-site polarity table. Evidence bar: **20 consecutive identical runs of each script, and again under deliberate load** — **RETURNED 2026-11-08, implementation report filed at `.git-exclude/review-request/182-pipefail-sigpipe-report.md`, awaiting review.** `drift-scan.sh` got the full bar: 20/20 idle, 20/20 under load average ~43. `route-contracts-check.sh` costs ~100-150s/run (E7 forks a `grep`/`awk`/`sed` per candidate file × function across 36 traits), so the full 20+20 was impractical this session — ran 9 confirmed-clean runs instead, including one spanning load average **144 → 45**, at and above the handoff's own cited trigger, not a scaled-down stand-in for it. Both named false failures confirmed stopped (`0.33.0`, `deployment/production.md`); E7 and the closing `✅` now appear on every run, with figures byte-identical to the prior review's own RFC 180 baseline — no check's logic changed. **Found what the handoff's own sample did not**: its own audit was bounded to `grep -q`/`head` and reported no false-pass site; tracing actual consumer logic (not just shape) found **one in each script** — `drift-scan.sh`'s per-file docs-link-integrity gate (a miss silently skips scanning that file's own links, no counter records it) and four sites feeding `route-contracts-check.sh`'s E7 caller-attribution chain (a miss can reclassify a real, unexempted `written`/`chokepoint` DEFECT as the non-failing `no_caller` bucket instead of computing it at all). Also found a vocabulary gap: an `awk` script with its own `exit`, fed by a pipe rather than a file argument or a here-string, is the same hazard shape as `grep -q`/`head` — 4 such sites in `route-contracts-check.sh`, 0 in `drift-scan.sh`, none in the handoff's own sample |
| after the next cut | **minor** | **RFC 181's own worked consequence, recorded so it is not rediscovered**: `rfcs/handoffs/TEMPLATE.md` now defaults `Target release` to minor and asks for a patch *argument* covering both halves — (a) nothing newly possible, **a new CI gate or workflow included**, and (b) no caller must change anything. The template is deliberately the home for this rather than an RFC: **RFC 168 §4.2 put the identical requirement in an RFC on 2026-10-31 and the architect's own RFC 179 handoff skipped it four days later**, while RFC 180's handoff — written to the same template — stated its reason and so let the owner challenge it. A rule in a template reaches every dispatch; a rule in an RFC reaches whoever re-reads that RFC. **Nothing to build here** — this row exists only to record why the placement was chosen, since the next person to tidy the template will otherwise move it back |
| ~~0.92.0~~ | **minor** | ✅ **shipped 2026-11-03** — **RFC 141 cycle 2 + 2b**, closing RFC 141. The OIDC clients screen, which did not exist: `GET /admin/console/clients` answered **200** and rendered *"Page not found"* to a signed-in operator. Four write routes gained the **CSRF control their own module doc claimed and lacked** — the doc said a cross-origin JSON POST was impossible because preflight blocks it, the handlers never checked `Content-Type`, and `text/plain` is CORS-safelisted. **`created_at` could not be reported** by `clients.json` since migration 0001. Two CSP violations found only by running the screen. Then **cycle 2b**: `classify_insert_message` matched `_UNIQUE` but not `_PRIMARYKEY`, so a duplicate value answered **500** wherever the primary key *is* the uniqueness constraint — which, with 61 `PRIMARY KEY` declarations and one `INTEGER` among them, is nearly everywhere. **Ten paths branched on a `Conflict` that could not occur**, including an invitation-acceptance record lost permanently. One `||` fixed all ten. **Retracted at this cut: RFC 133 half B's "cross-environment" bundle offset was `gzip -9` against the default level** (RFC 133 §16) |
| ~~0.92.1~~ | patch | ✅ **shipped 2026-11-03** — **CHANGELOG archive split** (RFC 028) — the file states it keeps the most recent **five** minor versions and holds **eight** (0.85–0.92) at **79 KB of its 80 KB budget**. The byte guard has never fired and the five-minor rule is checked by nothing; `changelog-archive-split.sh` only measures bytes and nothing runs it. **The next cut crosses the budget.** Recorded at the 0.92.0 cut rather than done in it: a split creates archive files and moves history, and its link integrity should be re-verified on its own |
| after 0.92.0 | patch | **`worker-build` installs without `--locked`** — hygiene, and **no datum behind it** after RFC 133 §16's retraction. `trunk` is installed `--locked` in four workflows and this is not; a pinned version whose dependency graph floats can produce different output. Worth a cycle on its own merits, with verification that 0.8.4's lockfile still compiles on 1.98.1 |
| ~~0.92.1~~ | patch | ✅ **shipped 2026-11-03** — the control stage 1 documented does not hold: `is_json_content_type` substring-matches, so `Content-Type: text/plain; x=application/json` (CORS-safelisted essence, no preflight) passes it. Third instance of this RFC's own sentence, one per half. — **RFC 152 half D stage 1** — the measurement, plus the **11 `N/A (JSON)` cells** whose stated CORS preflight never happens (verified live). Stage 2, the 18 `N/A (bearer)` rows, is unscheduled until that measurement answers whether any real caller authenticates to them by cookie |
| ~~0.92.2~~ | patch | ✅ **shipped 2026-11-03** — **RFC 170** (accepted 2026-11-01), **both halves**: the credentialed job *and* RFC 147's sweep refactor, since the acceptance was of the whole RFC — one CI job with migrated D1 and a seeded credential, closing RFC 147's sweep at `exercised` and restoring the admin cookie's live witness; **moves the workflow count off 14**, which the manifest gate asserts |
| ~~0.92.5~~ | patch | ✅ **shipped 2026-11-04** — **E7**, RFC 171 §3 Q1's check — the gate was briefly RED on `main` (13/14) because the architect dispatched "build the check" plus "fix nothing" with no exemption mechanism, which cannot hold in a green tree. Follow-up dispatched 2026-11-04: split E7's two shapes (26 chokepoint / 5 written) and exempt both by name, the `E6_BEARER_LEGACY_EXEMPT` pattern. **CUT BLOCKED until the gate is green.** — 36 traits, 156 methods, 2 live defects, 3 chokepoint-shape, 7 classifier gaps; its arithmetic is owed a per-section subtotal (102 of 156 methods visibly reconcile)** — **RFC 171 §3 Q1** (accepted 2026-11-03) — the **producer** question: for every `PortError` variant a handler matches, can the adapter behind that call return it? **The census is a stage, not a release** — its number decides the check's shape, same discipline as RFC 166 §3, and the two are deliberately **not merged**: one asks whether a definition has a caller, the other whether a matched variant has a producer. This is the half that would have caught all ten of RFC 160 §4.11's paths — six operator messages that cannot be displayed, three `api_v1` responses answering 500 where they document 409, and an invitation acceptance lost for good |
| after RFC 171 §3 Q1 | patch | **RFC 171 §3 Q2 — now unblocked**: 0.92.2 shipped the credentialed job this needs — the **parity** question: the in-memory double and the D1 adapter must agree on each port method's documented error classes. They disagreed about `Conflict` for eleven releases and the double was the one that was right, so every host test was green over it. **Not host-testable** — `cesauth-adapter-cloudflare`'s repository code needs a worker runtime and real D1, which is exactly the job RFC 170 builds. The half that would have caught the *cause* |
| ~~0.92.1~~ | patch | ✅ **shipped 2026-11-03, closing RFC 172** (**P0**) — `POST /webauthn/register/start` takes the account it registers a passkey for **from the request body** and authenticates nobody; `register_finish` writes the authenticator and then issues a session for it (*"Registration doubles as a first-login"*). Given a user id, account takeover in two unauthenticated requests. **Exposure today: none — nobody has deployed this tree**, which is the only thing between urgent and incident. **Ahead of RFC 170 and RFC 171 §3 Q1.** Found by RFC 152 half D stage 1, which recorded the fact as a CSRF justification without recognising it. **The RFC's own §4 was corrected before dispatch (§4.1)**: the fix takes the subject from the session, not from deleting the parameter — the `user_id: None` branch mints a UUID with no `users` row and writes an orphan, which `register_finish`'s own `tenant-default` fallback hides |
| after 0.92.x | patch | **The `required (Content-Type)` control rests on an absence nothing guards** (found 2026-11-03 reviewing RFC 172). It is sound only while no `Access-Control-Allow-Origin` exists anywhere in this worker — true today, documented in prose at `routes/deletions.rs:70`, and enforced by nothing: `grep -rn "Access-Control" scripts/ .github/workflows/` has no matches. Add a CORS header and **four routes silently lose the control their rows claim** while every gate stays green. **The gate is one line**: assert the repo-wide count of non-comment occurrences is zero |
| ~~0.92.2~~ | patch | ✅ **shipped 2026-11-03** — **RFC 173** (**P1**; **the acceptance carries no quotation unlike 170/171/172 and the architect has no record of it** — `0de873e` cites the review's *recommendation* as its authority, and a recommendation is not an authorization; the work is not in doubt): small, **P1**) — `session_index_audit` binds an `i64` straight into D1, which `wasm_bindgen` turns into a BigInt that D1 rejects, so it **has never read a row since 2026-05-06** — and its error path `return Ok(..)`s, so the operator-facing cron status has recorded a **successful** pass with 0 rows walked every day since. Zero drift is also what a working detector reports, so there was nothing to notice. **Found on RFC 170's very first rehearsal**, and it is that job's third assertion — the scope fence's own condition, met. The remedy `d1_int` is `pub(crate)` in the adapter crate, unreachable from the one caller outside it |
| after 0.92.x | patch | **A derived check for the workflow count** — RFC 170's stale-phrase pattern guards the *superseded* wording (`thirteen (workflows|names|checks)`), so the **next** workflow added leaves `contributing.md`'s three prose counts stale exactly as this one did. **The architect's specification error**: a pattern over past wording is a regression guard and cannot see a future drift. `drift-scan.sh` already has four derived checks; this one counts `.github/workflows/*.yml` and the manifest's `release` array and asserts the prose numerals match |
| ~~0.92.3~~ | patch | ✅ **shipped 2026-11-03, closing RFC 174** (**P2**) — `POST /admin/console/config/log_level/apply` writes to an undeclared KV binding, nothing would read it if it landed (`LogConfig::from_env` never touches KV), and the handler then writes a hash-chained **`OperationApplied` audit row saying the level was applied**. The operator is told it worked, the record of truth says it worked, and the log level cannot change at runtime. **§3 is a real question**: make the feature real (**minor** — a runtime override that has never existed) or remove the action and say the level is deploy-time. **Corrected by a live probe before anything was built** (§0): the console renders **zero** forms, so no log-level control exists in the UI, and the apply route answers **400 `csrf_token required`** to the only form that posts to it — before the KV write or the audit row. **No `log_level applied` audit row has ever existed.** So *"the operator is told it worked"* was false, and the premise on which the architect called this the owner's call — that (b) removes an operator affordance — did not hold either. Removal is cheaper and better supported than when it was proposed; routes 194 → 192, E6 94 → 92. **The architect's "keep `core::admin::preview`" instruction was wrong and is reversed**: its stated reason — the generic bucket preview/apply pair as the obvious future consumer — is false (`config::preview` returns plain JSON and never used any of it), and the orphan is not two functions but **two whole modules, 8 public items, 19 tests**. Keeping it would deliberately create the class RFC 166 exists to stop, in the release that removed its only consumer. Deleted, with a dated pointer in RFC 166 §3's census to the recoverable commit. Found by sweeping the class RFC 173's own KV fix belonged to |
| after 0.92.x | patch | **Extend the staleness discipline to `e6_mechanism_check`'s arms** — removing the last row that uses a mechanism leaves its `case` arm matching nothing, and **nothing fails**: the scanned-but-never-matched rule covers `NAMED_NON_HANDLERS` and the exemption lists, not the mechanism table. Found while scoping RFC 174's removal, which will leave exactly that dead arm (`preview-token binding`) and removes it by hand. Same lesson RFC 152 half D's cycle taught: a gate's unused code path is not a working code path |
| after 0.92.x | patch | **`unused_imports` is denied in `cesauth-backend` only, and `core`/`frontend` have three live warnings to show it matters** — `ClientId` in `service/revoke.rs`, `js_string_literal` in `templates/login.rs`, `frame_with_flash` in `templates/security_center.rs`, all pre-existing (found during RFC 174's cluster deletion, which could not have caused them). RFC 157 rejected a command-line `-D` because it reaches dependencies too; **the crate-attribute route was always available for the other crates and was never taken**. `contributing.md` already calls this "the one gate with no workflow of its own" |
| ~~0.92.6~~ | patch | ✅ **shipped 2026-11-07, and the diagnosis it carried was wrong twice** — this row said RFC 028's five-minor and ~80 KB rules were in conflict with **the architect's entry length** as the cause, and recommended dropping the five-minor rule. **Measured at the 0.92.6 cut, both halves fail.** (1) **There was never a conflict**: Requirement 1 reads *"the most recent ~5 minor versions (a number large enough to cover most 'what shipped recently' queries, **small enough to keep the file under ~80 KB**)"* — the budget is given as the *reason for* the five, so there is one rule and one derived estimate, not two rules. (2) **Entry length was the wrong variable and has been falling, not rising**: mean B/entry by archive file is **9,316 (0.31–0.40) → 5,697 (0.50–0.59) → 3,302 (0.70–0.79) → 2,644 (0.85–0.87) → 2,150 (0.88)**. The real driver is **cadence**: releases per minor rose **1.00–1.17 (v0.31–v0.49) → 2.90 (v0.70–v0.79) → 4.00 (v0.89–v0.92)**, so "five minors" meant ~5 entries when RFC 028 was written and ~20 now. (3) **And "the enforced rule won" was false too — neither rule is enforced.** `git grep` for the budget across `scripts/`, `.github/workflows/` and `Makefile` finds it only in `changelog-archive-split.sh`'s own guard, which a human must run. **RFC 028 Step 5 specified a CI budget check as runnable bash and it was never built** (the RFC's header says so). The byte rule won by being noticed at a cut. **This cut archived 0.89** (25,206 B), root 81,024 → 55,818 B, splitting **down to a floor** rather than just under the ceiling. Direction recorded in RFC 028's 2026-11-07 note; the gate is dispatched separately |
| after 0.92.6 | patch | **Build RFC 028 Step 5's budget check — the rule it enforces is six releases old and has never had a gate.** Step 5 already specifies it as runnable bash (`CHANGELOG_BUDGET_BYTES=$((80*1024))`, `ROADMAP_BUDGET_BYTES=$((40*1024))`); it was never built, and that absence is the whole reason a derived figure drifted in prose for months and two reader-facing surfaces carried a wrong account of why. **Belongs in `scripts/drift-scan.sh`**, beside the release-reconciliation check, not in a new script. **Green on arrival**: after this cut `CHANGELOG.md` is **63,275 B of 81,920** (18,645 B headroom, ~6 cuts at the recent 2.9 KB/entry), so the CHANGELOG half passes the day it lands — the E7 and RFC 178 lesson applied in advance rather than after a red `main`. **The ROADMAP half does not** (next row), so the check must ship with that side exempted by name and dated, the `E6_BEARER_LEGACY_EXEMPT` / `KNOWN_NO_STYLESHEET` shape: reporting on every run, failing as stale the moment the file drops under budget |
| after RFC 168's backstop | **minor** | **`ROADMAP.md` is 184,474 B against RFC 028's 40,960 B budget — 4.5× over, ungated, and RFC 028's own diagnosis of it is wrong.** Re-measured 2026-11-07, by section: **`## Planned (0.x)` is 172,048 B — 93.3% of the file.** `## Shipped` is **6,096 B, 3.3%** — so **RFC 028 Requirement 3 / Step 3, which says to archive older *Shipped* rows, addresses 3% of the problem**, and its Outstanding note's *"61 shipped rows inline"* blamed the wrong section. Inside Planned: 42 table rows totalling ~43 KB (20 completed 24,891 B, 21 open 18,305 B) and **1,963 lines of bullet prose below the table, ~121 KB**, which is the actual bulk — still describing work shipped in September (`Shipped 2026-09-15`), carrying test counts from **801** tests against today's **1,675**, and embedding SQL blocks. **The defect is that the planning narrative was never pruned as items shipped**, not that the Shipped table grew. Needs its own cycle and real judgement — 1,963 lines, each needing "did this ship, and is any of it still true?" — which is why it is not a `sed`. **Sequence it after the level backstop**: a file nothing checks will drift again, so the gate (RFC 028 Step 5, its ROADMAP half exempted-by-name until this lands) should exist first. The architect's own row-writing rule is now in this file's header, but **that governs 18 KB of 184 KB and does not fix the breach** |
| ~~0.92.7~~ | patch | ✅ **shipped 2026-11-07, closing RFC 179 §4/§5/§6** — **RFC 179 — R2a imported the components and left the stylesheet behind. ACCEPTED and DISPATCHED 2026-11-07** (**P2**), §4 and §5/§6 in one cycle because §4 alone makes the gate vacuous. **Three corrections to the RFC while writing its handoff, all mine, all a matcher bounding its answer (§10.1): the denominator is 96 not 84 (the 9 computed sites add 12 names a literal grep cannot see); a third attribute form exists (`class=\\"…\\"` escaped in `format!`, 31 sites, all outside this scope); and `comm` on locale-sorted input returned 15/60 where `LC_ALL=C` gives 17/58 — the sums reconciled either way, so a reconciling sum is not validation.** Root cause now stated properly (§8.2): `BASE_CSS` already defines `.visually-hidden` with the **same clip-rect rule** at `chrome.rs:184-192` and the server templates use it successfully — so this is **two names for one behaviour, one styled and one not**, and converging them is §8 work. Answers the owner's question of whether RFC 131 R3's queue position holds: **it does not, and not for the reason anyone recorded.** The missing CSS is not R3's unstarted design work — it is the half of **R2a** (shipped 0.82.0) that was never imported, and `crates/ui/assets/base.css` at the **same pin `df3d9d0`** R2a took the components from already contains `.sr-only` at lines 86-94. `rfcs/done/135-wasm-under-csp.md` §4's *"presentation wiring is RFC 131 R3's"*, which the architect repeated twice in RFC 178, has been describing a missing file copy as unstarted design work for fourteen releases. **Six elements authored invisible render visible**, including `<p class="sr-only">"csrf: "{d.csrf_token}</p>` on `/admin/tenancy/tenants/:tid` — reachability traced end to end through `lib.rs:327` → `operator_json_api::shell` → `leptos_html_shell` → `app.rs:91` → `tenancy.rs:175`. **Not exploitable** (a CSRF token without the session cookie authorises nothing); it costs one layer of defence in depth to screenshots and screen-sharing, plus five pure-confusion defects. **The serving path is already built**: `Makefile:204` copies `static/*` → `dist/assets/`, the `<head>` is a `format!` in `leptos_shell.rs`, CSP is already `style-src 'self'` with no change, Trunk is not involved. **And §5 is the larger half**: RFC 178's gate asserts `ruleCount > 0`, which **a stylesheet containing only `.sr-only` satisfies** — so landing the fix bare would flip the gate from loudly-exempt to quietly-passing while **84 distinct class names** stay unstyled. It must become a census with a visible numerator (`84 = 1 + 83 + 0`), and §6 states up front that **9 `class=` sites compute their value in Rust** (2 of them `format!` over a caller-supplied prop, so **not statically enumerable**) and must be declared out by name — the exemption named as a deliverable rather than discovered after a red `main`, which is the mistake E7 made at 0.92.5 and RFC 178 §4 repeated **REVIEWED 2026-11-07, accepted, `c1535bb`, CUT READY.** Everything re-runnable reproduces: the rule `diff`s byte-identical against the mockup at `df3d9d0`, host 1,675/0/4/12 unchanged, E7 `156 = 8 + 31 + 117`, drift-scan clean, `migration_chain` 35, Worker bundle **889,049 B +77** with both sha256 prefixes matching the report. **Two findings, both advisory, and the substantive one is my spec's fault**: (A) the declared-out sites are grounded on *"no `<Badge` usage exists in scope"* **alongside** the correct non-enumerability reason — the usage clause goes false the moment R3 gives the primitives call sites, while the exemption stays correct, so a later reader finds half its grounds stale and deletes a still-needed declaration; (B) **"no call sites" is true of every imported primitive, not two** — `Badge`, `MetricChip`, `MetricStrip`, `Alert`, `Stepper`, `ScopeBreadcrumb`, `DensityToggle`, `EntityList` all zero — so if reachability were the criterion it would exclude **67 of the 96 names, not 2**: 29 live in `pages/`, 55 only in uncalled `components/`, and **all 12 computed names come from `components/` because all 9 computed sites do** (29 + 67 = 96). The gate reads ~3× worse than the user-visible reality and will score `components.css` as fixing classes that still never render. **RFC 179 §5's "used by the CSR markup" never distinguished present-in-source from can-reach-a-browser**; the team built the former consistently and their 96 is right for the spec given. **Also: Playwright 23, the live census and criterion #2 are `observed`, not `exercised`** — `trunk` cannot be installed here either, so I could not re-run them; their evidence drives all six sites, names each auth path, and reports two of its own methodology errors (`isVisible()` false-positives on clip-hiding; a race against the seeded invitation insert) |
| after 0.92.7 | patch | **Partition the RFC 179 census by reachability — the number currently overstates the gap by more than 2×, and the ambiguity is the architect's.** Finding B of `.git-exclude/reviewed/179-stylesheet-and-census-review.md`. The gate reports `96 = 1 styled + 95 not-yet-styled + 0 unclassified`, but **67 of those 95 cannot render at all** — they come from the 17 imported primitives, every one of which has zero call sites (R2a's own 0.82.0 entry: *"referenced by nothing yet"*), and all 9 computed-`class=` sites live there too, so all 12 resolved names are unreachable as well. Reachable today: **29** in `pages/`. Target shape: `96 = 1 styled + 28 reachable-but-unstyled + 67 unreachable (uncalled primitives, RFC 131 R3) + 0 unclassified`, `unclassified` still 0. Two reasons beyond tidiness: a reader reacts to the wrong number, and **when RFC 179 §8 imports `components.css` the gate will score as fixed a large set of classes that still never render.** Also fold in Finding A: drop *"no `<Badge` usage exists in scope"* from the declared-out grounds, or mark it explicitly as context — it expires when R3 lands while the non-enumerability reason does not, and a correct exemption whose stated reason goes stale first is the inverse of the trap these gates exist to close |
| after 0.92.7 | patch | **`trunk` cannot be installed on this machine, so one whole surface is unverifiable locally by anyone.** `cargo install trunk --locked` fails compiling `libdeflate-sys` (transitive and non-optional, via `oxipng`) against GCC 16.2.1 — a hard macro-expansion error in its SIMD template code, with no newer `libdeflate-sys` published; a `CFLAGS` relaxation and a dependency bump both failed, and executing a downloaded prebuilt binary was correctly declined rather than routed around the session permission policy. **Consequences, both now load-bearing**: (1) the frontend static asset's size and hash are unmeasurable here — **the long-standing `317,718 B` figure has never been independently confirmed, by the dev team or the architect**, and only CI's `Trunk release build` exercises it; (2) `wrangler deploy --dry-run` refuses to run without `crates/frontend/dist`, so even the **Worker** bundle needs an empty `dist` created by hand (sound only because `LEPTOS_JS`/`LEPTOS_WASM` are hardcoded consts at `leptos_shell.rs:85-86`, not read from it) — and the failed `make build-frontend` at the 0.92.6 cut **deleted** the stale `dist` that had been making the measurement possible; (3) `crates/frontend/index.html`'s dev-parity question and the whole browser suite are `observed` from the dev team's runs, never `exercised` by review. Options: pin a `libdeflate-sys` that builds, vendor a Trunk binary through an approved path, or replace Trunk's role with the `cargo build` + `wasm-bindgen` + `wasm-opt` sequence the dev team already proved equivalent for everything but the `-Oz` pass |
| after RFC 179 | patch | **The server-rendered half is mostly unstyled too, and nobody has measured it until now.** Found 2026-11-07 writing RFC 179's handoff, recorded as **RFC 179 §8.1** and scoped out of it deliberately. RFC 178 said the *end-user* app ships no stylesheet — true and incomplete. The server-rendered surfaces **do** have one, `BASE_CSS` in `templates/chrome.rs`, and it covers a minority of what they use: **75 distinct class names across `admin/`, `tenancy_console/`, `tenant_admin/` and `templates/`, against 22 class selectors `BASE_CSS` actually defines — 17 styled, 58 with no rule anywhere.** `btn-primary`, `card`, `data-table`, `badge-ok`, `alert-info` and 53 more render unstyled on the operator console today. **Needs its own measurement before a fix**: these directories write `class=\"…\"` **escaped inside `format!` strings** (31 sites), which the matcher used for the CSR census cannot see at all, so the 75 must be re-derived with all three attribute forms. **And it makes RFC 179 §8's consolidation a three-stylesheet question, not two** — `BASE_CSS` (server), the imported `base.css` (CSR), and RFC 176 §6.2/§6.3's typography tokens, with `design_tokens.rs` already duplicating four colour values across two of them, which is what made RFC 176 §6.1b necessary |
| ~~0.93.0~~ | **minor** | ✅ **shipped 2026-11-08, closing RFC 180 / RFC 131 R2b** — reviewed and accepted, `4b700b9` — **RFC 180 — ACCEPTED and DISPATCHED 2026-11-07**, once `0.92.7` was tagged (held until then deliberately: a minor's code on `main` would have forced RFC 179's patch cut to the higher level). **The handoff adds a triage table the RFC did not have**: a name-word-overlap heuristic over all 47 keys produced noise (`ConfigTitle ~ SecurityTitle` on the shared token "Title"), so it specifies comparing **rendered strings** instead and works six rows — one exact map (`SessionsTitle` is `SessionsPageTitle` in both locales), one map with an en-casing decision to record, three judgement calls, and **one trap: `ScopeTenant` must NOT map to `AdminScopeTenant`, whose string is parameterised ("Tenant: {slug}") — a name-similarity pass maps it confidently and ships a literal `{slug}` to a user**. Every candidate must be checked for substitution placeholders before mapping — R2b is 47 keys, not a catalog merge, and stopped being blocked on 2026-09-24. PROPOSED 2026-11-07, awaiting acceptance** (**P3**). The scoping proposal RFC 131's R2b correction owes. **RFC 132 §13 q1 reads ANSWERED (2026-09-24) and says "R3 is no longer blocked"**; RFC 131's R2b paragraph still said *"deferred ... on 2026-09-09"* and the architect cited that stale line **to the owner in conversation** as live evidence of an unanswered dependency. q1's answer is also the input R2b needed: pre-auth is server-rendered, so a reactive locale hook was never a candidate for `auth_shell.rs` and the conflict dissolves. **Measured, the scope is 5× smaller than RFC 131 describes**: the ten i18n-using files reference **47** distinct keys, not 263, and **exact-name overlap with core's catalog is 0**, so nothing collides. **RFC 131's "175" is stale — core has 171** (census reconciled to 247 raw lines, 0 unaccounted; the mockup's 263 reconciled to 363). Core is rich exactly where the shells are not (19 `Sessions*`, 28 `Security*`, 19 `Audit*`) and **empty** where they are (`Config`, `Tokens`, `Operations`, `Scope*`, `Terms`, `Privacy`, `PoweredBy`, `Suspended*`, `PermissionDenied*`: zero each). **`auth_shell.rs` — the file the whole deferral rested on — needs four strings**: `PoweredBy`, `Privacy`, `Status`, `Terms`. Direction: **delete the mechanism rather than import it** — no second `Locale`, no `Msg`, no reactive `LocaleContext` (that second catalog is what ADR-013 declined); the locale is **already in the DOM** since `leptos_html_shell` emits `<html lang>`, so read it once at mount and extend `MessageKey` additively. Noted while measuring: **the CSR app has no locale handling at all** and hardcodes both languages at once — `clients.rs:350` renders `"操作"` while `sessions.rs:96` renders `"Actions"`, in one tree |
| **R3's handoff, as a required section** | — | **Six sidebar destinations in R2b's shells have no registered route.** `/admin/console/investigate`, `/admin/tenancy/users`, `/admin/t/:slug/{roles,groups,oidc-clients,audit}` — verified at review by diffing all 27 comment-stripped path literals in the new components against `lib.rs`. **Harmless now** (dormant, nothing routes them) and correctly out of RFC 180's scope, but **six sidebar links 404 the moment R3 mounts these shells**. Named in inline comments today, which is the wrong home: R3 will be editing those files and needs it in the handoff. **Nothing to build** — this is a note that must reach R3's dispatch |
| after RFC 168's backstop | patch | **Share route constants between backend and frontend — the RFC 108 exclusion now has evidence, not just principle.** `drift-scan.sh`'s RFC 108 check excludes `pages/`, `app.rs` and now `*/components/*` (widened at RFC 180, correctly: same CSR reasoning, latent only because `primitives/` has no `href`). Its comment has promised a follow-up RFC on shared route constants since RFC 108. **RFC 180 is the measured case**: 27 live path literals in the new shells, **three wrong and fixed by hand** (`/admin/console/dashboard`, `/admin/t/{slug}/overview`, `/me/sessions`), **six pointing at routes that do not exist**, and **zero of the nine caught by any gate**. Also one route written two ways in two files — `/admin/t/{s}/roles` and `/admin/t/{tenant_slug}/roles` — two conventions inside one cycle, which is what a shared constant prevents. Sequence after the backstop |
| after RFC 168's backstop | patch | **`for_each_key`'s exhaustiveness pin and its iterated array are not checked against each other** — `crates/core/src/i18n/tests/lookup_completeness.rs`. The `match` arm pins every variant (a compile error if one is missed); a **separate** hand-written `let all = […]` array is what the completeness and dedup tests actually iterate. **Only the pin is enforced**: a key added to it but omitted from the array compiles, passes both tests, and is silently uncovered by the two tests whose entire job is completeness. RFC 180 added 41 keys by hand to both lists and got it right — verified at review, all three sets identical at **212** — but nothing made them. Fix: assert the two agree, or derive the array from the pin with a macro |
| ~~0.93.0~~ | **minor** | ✅ **shipped 2026-11-08 — superseded by the `0.93.0` row above, which records the cut; this row is the dispatch record and was left open by mistake until 2026-11-10.** **RFC 180 — RETURNED 2026-11-08, implementation report filed at `.git-exclude/review-request/180-r2b-catalog-and-import-report.md`, awaiting review.** All ten files landed under `components/{shells,nav,domain}`, dormant; the mockup's locale mechanism deleted, not imported (`LocaleToggle` included — a live switcher, barred regardless of fixed-vs-reactive). The triage closed at **`47 = 6 mapped + 41 added + 0 unresolved`** — one mapped key beyond the handoff's own six pre-flagged candidates (`TenantAdminInvitations` → `TenantInvitePageTitle`, found only by sweeping the full catalog for exact-string matches, not the named candidates), and the `ScopeTenant`/`AdminScopeTenant` trap avoided (checked, added, not mapped). Host tests **1,677/0/4** (+2, the two `auth_shell` rendered-string tests — the 41 new variants add no test count on their own since the completeness tests are not per-key parameterized). RFC 179 census **96 → 136** (static arithmetic only; live Playwright still blocked by the same `trunk` failure RFC 179 disclosed), with two new computed-class sites and one new non-enumerable site folded into `stylesheet-presence.spec.ts`'s own constants. Worker bundle **889,072 B → 890,352 B, +1,280 B**, attributed entirely to `cesauth-core`'s i18n growth — none of R2b's CSR files reach the Worker build at all (`components` is `csr`-gated like `app`/`pages`). **Two findings along the way, both fixed in-cycle, neither a scope change**: `drift-scan.sh`'s RFC 108 hardcoded-URL check had never excluded `components/` the way it already excludes `pages/`/`app.rs` for the identical stated reason (`components/primitives/` never had an `href` before R2b's shells); and three of the mockup's own hrefs disagree with what the worker actually registers (`/admin/t/{slug}/overview` vs `/admin/t/:slug`, `/admin/console/dashboard` vs `/admin/console`, `/me/sessions` vs `/me/security/sessions`) — corrected rather than carried forward, since nothing requires preserving a mockup bug. Six other links (tenant roles/groups-list/oidc-clients/audit, operator cross-tenant-users-list, console `/investigate`) have no backend route to point at and are left named as placeholders, not routed around |
| ~~0.92.4~~ | patch | ✅ **shipped 2026-11-04, closing RFC 175** (**P2**, downgraded at review by the architect who wrote the P1) — `POST /admin/console/tokens/:id/disable` returns success for an id that does not exist or is already disabled, because the adapter never asks whether the `UPDATE` matched a row, and the handler then writes **`AdminTokenDisabled` into the hash-chained audit log**. Its `Err(PortError::NotFound) => 404` arm is already written and **cannot fire**. **Bounded**: no live token stays valid while the operator believes it was revoked, so this is an integrity defect in the record, not an exposure; reachable only by a script or direct API client — **the architect's "stale list page" claim was wrong**: `GET /admin/console/tokens` renders zero forms, never mentions `/disable`, and the route is bearer-header-only. **Found by RFC 171's census on first use, in a trait that RFC never examined.** Carries the `create` sibling — plain `run_err` against a real `UNIQUE` column, so the *"token hash collision"* arm the architect had built is dead too |
| ~~0.92.6~~ | patch | ✅ **shipped 2026-11-07** — **RFC 176 §6.1 `9b7dadd` + §6.1b `aa113e1` + RFC 177 `be285c8`, all reviewed, CUT READY** — §6.1 first fixed the ADMIN surfaces only: `templates/chrome.rs` carries its own copy of the four semantic tokens with the pre-fix values, so `/`, `/login` and `/me/security` still read success 3.11 and warning 3.76, both failing AA. The architect's own §6.1 handoff said "do not change any template's inline CSS", excluding by name the file carrying the half the owner asked about. §6.1b dispatched 2026-11-04 to bring `chrome.rs` to parity and widen the gate to both files; CUT HELD for it** (**P2**); **§6.2+§6.3 are a minor and not yet dispatched**; the layout/user-flow half stays unsized — measured, not reviewed, answering the owner's question about older users. **Five of nine semantic colour pairs fail WCAG AA for normal text** (`--success` 3.11, `--warning` 3.76 light; `--danger` 3.62, `--info` 4.07 dark; `--scope-tenant` 3.49 on white) and only one reaches AAA — **and the axe `wcag2aa` gate passes because it loads only `/` and `/login`, where these tokens never render.** `design_tokens.rs` has **zero typography tokens**; 13 distinct font sizes across four units, the commonest being **12px/13px/0.8em/0.85em**, and `px` ignores the browser default-font-size preference an older user is most likely to have changed. `min-height` appears nowhere, and the commonest control padding `2px 8px` yields a target **~18px tall against a 44px guideline**. §6 orders the fixes: the contrast arithmetic gate first (no browser, closes a class), then `rem` typography tokens with a 1rem floor, then a control-height floor. **The layout/user-flow half is explicitly not sized** — it needs the real screens driven, which 0.92.2's credentialed job now makes possible |
| ~~0.92.6~~ | patch | ✅ **shipped 2026-11-07** — **RFC 177 §4.1+§4.2 — ACCEPTED and DISPATCHED 2026-11-04** (**P2**); **§4.4 remains OPEN — acceptance did not close it, because the RFC offered two options and picked neither**; §4.3's measurement belongs to RFC 176 §6.3's minor — the half of the owner's frontend question RFC 176 §6 refused to size, now **measured by driving the running screens in Chromium** rather than reading the stylesheet. **`/me/security` leads with its most destructive action**: *"Request account deletion"* is the first `h2` a user reads **and the first control they reach by keyboard**, ahead of two-factor and sessions — on the page people visit to protect an account, at 17 px tall. No stated rationale; it reads like accretion. **`/login`'s first control is *"Sign in with passkey"***, a credential no user can currently create (RFC 172 required a session, RFC 174 confirmed no console affordance, RFC 131's surface is unbuilt) — so the working email path is two tab stops behind an unusable one. Also: **every focusable on all three measured pages is under 44 px, smallest 17 px**, which is the rendered-page evidence RFC 176 §5 inferred from padding. Three things already right and named as such: heading levels well-formed, every input labelled, screens genuinely sparse. **§5 understated its own cost and §5.1 corrects it**: the browser suite is anonymous-only (`PUBLIC_ROUTES = ['/', '/login']`), `/me/security` 302s without a session, and neither frontend page has a single `#[test]` — so the ordering gate needs a credentialed browser context the suite has no path to, and the handoff says report the estimate rather than half-build one. **The open question for the owner: does `/login`'s passkey button move behind the email path until registration exists, or does registration get built?** |
| after 0.92.x | patch | **No gate budgets the artifact that is the user interface.** `bundle-size.yml` explicitly excludes `crates/frontend/dist` as "a build product" and `trunk-release-build.yml` only `test -f`s the filenames, so `cesauth-frontend_bg.wasm` — **317,718 B gzip, a third of the Worker's 889 KB** — has no budget while the Worker's does. Found when RFC 177's reorder moved the frontend wasm by +180 B and left the Worker's unchanged, because those pages are CSR-only: **the architect's handoff predicted the wrong artifact would move.** Third instance of the same shape, with the axe gate's two anonymous pages and the token file that is not the user's |
| ~~0.92.6~~ | patch; **§3 is ANSWERED — the stylesheet was never lost** | ✅ **shipped 2026-11-07** — **RFC 178 — gates `dd64ee2` + §4b `5c08bcd`, both reviewed; the two gates now REPORT instead of blocking and the cut is unblocked.** The Playwright gate carries a dated `KNOWN_NO_STYLESHEET` naming `/` and `/login`, `E6_BEARER_LEGACY_EXEMPT`'s shape, with **three outcomes not two**: exempted-and-unstyled passes *and prints* every run, exempted-and-styled **fails** until the entry is removed — verified by the architect by forcing the branch — so the exemption is self-liquidating and the gate enforces permanently once R3 lands. The trunk step is **reported, not enforced** (RFC 142's precedent) with its `exit 1` commented and a note on when to restore it. Both are in `contributing.md`'s gate table, because a gate whose enforcement status lives only in a spec file is the next thing to be rediscovered. **§0 added at review: the finding was already on record twice** — `rfcs/done/135-wasm-under-csp.md` §4 (*"no stylesheet exists … Presentation wiring is RFC 131 R3"*) and RFC 131 (*"Axe reports zero violations on a page with no CSS, so contrast, focus-visible styling and target size are untested by construction rather than passing"*). Those two paragraphs contain RFC 178 §1's measurement, §2's two-paths explanation, RFC 176 §3's two-page gate scope and RFC 177 §1's sizes; **the architect measured three times instead of reading the record once.** **RFC 178's contribution is the gates, not the finding** — RFC 135 recorded the gap in prose and nothing failed for months — plus `sr-only`, the one consequence neither prior RFC names: with no stylesheet, screen-reader-only text is shown to everyone. **The owner's decision is now narrower and better posed: does RFC 131 R3's position in the queue still hold**, now that the gap is gated and visible? R3 owns `/` and `/login` and their presentation wiring, so the stylesheet is that slice, not a side task |
| ~~0.95.0~~ | **minor, earned** | ✅ **SHIPPED 2026-11-10, matching this scope with no additions** — **SCOPE, for the owner to review and authorize. Provisional until tagged** (RFC 181 §7.1). **Contents**: RFC 131 §0 slice 1 — the audit browser (dispatched 2026-11-09, with the dev team; row below) — plus `d0b0e0d`, already on `main` and dispatch-only. **Nothing else is in flight**, so nothing can overtake it. **Level: minor, and earned rather than defaulted** — it adds `GET /admin/console/audit.json`, a new route surface. **Explicitly EXCLUDED, each with its reason**: slice 2 (chain status) — its own cut, so failure attribution stays clean; **deletion of `audit_page`'s 545 lines** — parity is stated per section and the deletion is review's call, not its replacement author's; **any CSS** — the CSR app has one `.sr-only` rule and RFC 179 §8's import owns the rest, so this screen **will render largely unstyled and that is expected**; **the other five slices' surfaces**. **Gate deltas it should produce** (pre-stated so growth does not read as failure): route surface **194 → ~195, 1 added**; `route-contracts-check.sh` **194 → 195** with a new `route-contracts.md` row or E1 will say so; RFC 179 census **rises from 136** and must be reported, not suppressed; host tests rise; the level backstop reads **minor** and validates nothing. **A `patch claim` reading means the version was bumped wrongly — stop.** **Known risks**: `trunk` is still uninstallable here, so every browser-side claim arrives `observed`, not `exercised`, including the audit-write witness and the export-form drive — the two pieces of evidence that matter most in this slice; and `search_audit` has never had a production caller, so its behaviour under real D1 data is exercised for the first time. **Beyond this cut, rows stay keyed to sequence** (RFC 181 §7.1): slice 2, then RFC 166 §3's census and RFC 163, then slices 3–6 |
| ~~0.96.0~~ | **minor, defaulted** | ✅ **SHIPPED 2026-11-10, `816293f`, CI 14/14 green — matching this scope with no additions.** Bundle landed at **893,683 B**, not the 893,667 B predicted here: +67 B `thiserror` ride-along **and +16 B from the version string itself**, which is why this project measures after the bump. **SCOPE, as the owner reviewed and authorized it** (RFC 181 §7.1). **Contents, UPDATED 2026-11-10 — this scope has changed since the owner reviewed it**: RFC 183's Verus pilot (dispatched 2026-11-10, five-day box, row below), **plus RUSTSEC-2026-0459's dependency bump** (next row). Nothing else is in flight. **Level: minor by default, NOT earned** — `verification/` is out-of-workspace, the only in-tree change is a `drift-scan.sh` check, and the advisory fix is a dev-dependency bump, so no route, type, knob or caller obligation moves. A patch argument is genuinely available for both halves and **I am not making one**; silence means minor. **The artifact does move, by 67 B**, because `thiserror 2.0.18 → 2.0.21` rides along and is a workspace dependency. **Explicitly EXCLUDED**: slice 2 (chain status) — next in sequence, not bundled, so a product slice and an assurance experiment do not share a review surface; any production-code annotation (RFC 183 §2 forbids it, and needing it is a reportable finding); Verus in CI; a second proof target. **Gate deltas it should produce**: route surface **195 pairs, 0 added, 0 removed** — if anything is added, something reached the Worker that should not have; Worker bundle **893,600 → 893,667 B, +67 B** — the RUSTSEC `thiserror` ride-along above, and nothing more; `drift-scan.sh` gains one check and stays exit 0; everything else flat. **Known risks**: the plausible outcome is **reject** — Kani would likely discharge the same obligations without a copy or a drift check — and the handoff says plainly that a clean rejection is a success, so **this cut may ship a pilot whose verdict is "do not adopt"**, which is the intended shape and not a failure; the toolchain is owner-installed, unpinned, and an upgrade is intended, so a five-day box may end in "abandoned, would not build", also a result. **Beyond this cut, sequence-keyed**: slice 2, then RFC 166 §3's census and RFC 163, then slices 3–6 |
| ~~in 0.96.0~~ | **minor** | ✅ **RUSTSEC-2026-0459 cleared 2026-11-10, same day it reddened CI** — `libsqlite3-sys` via C SQLite **CVE-2026-119375**. **Not caused by any cut**: the advisory DB updated `2026-11-09 17:13 UTC`, which is why `0.94.0` was 14/14 green and `0.95.0`'s `audit` and `Cargo deny` jobs went red with no code change. **Not exploitable here, for two independent reasons, each verified rather than assumed**: (1) `cargo tree -i` shows `libsqlite3-sys` reaching the tree **only** as `rusqlite` under `cesauth-migrate-test`'s **dev-dependencies** — it is in no Worker build and no artifact; (2) the advisory's own precondition is *"a process that opens a database file, with its `-wal`, that a less trusted party could have written"*, and `migrate-test` runs the migration chain against an **in-memory** database — no file, no WAL. **Fixed properly rather than exempted**: `rusqlite 0.32 → 0.41.1` lifts `libsqlite3-sys 0.30.1 → 0.39.1`, clearing the advisory's `>= 0.39.0` requirement. `cargo update -p libsqlite3-sys` alone could not reach it (0.32 pins 0.30.x) and 0.37 only reached 0.35.0, so the bump had to go to 0.41.1. **`cargo audit` now exits 0**; `migration_chain` holds at **35**; host tests unchanged at **1,687**. **The artifact moves 67 B** (893,600 → 893,667) because `thiserror 2.0.18 → 2.0.21` rides along as a workspace dependency — disclosed rather than described as artifact-neutral |
| ~~in 0.96.0~~ | **minor** | **RFC 183 — Verus narrow pilot. DISPATCHED 2026-11-10**, the hold released by `0.95.0`'s tag (**P3**, small by mandate, five working days). The owner installed Verus and agreed to move it out of Category D **in the narrow-pilot shape**, not the broad adoption strategy §12 declined. **Target, verified at drafting**: `crates/core/src/totp.rs:242-260`, RFC 4226 dynamic truncation — two obligations over all 2^160 HMAC outputs, `offset + 3 < 20` (no index can panic) and `bin_code < 2^31` (what `& 0x7f` is for, stated nowhere). **Well-shaped for Verus specifically**: computed slice index, masks, shifts, pure, total, no strings, no `async`, no traits. **`constant_time_eq_bytes` is explicitly NOT the target** despite being the obvious pick — its whole purpose is a **timing** property and Verus cannot express timing at all, so proving it would certify the one thing nobody doubts. **No bug today**: `& 0x0f` bounds the offset and the array is 20 bytes. What is true is that the indices are runtime-checked, the invariant tying the mask to the bound is unstated, it sits on the live MFA path (`routes/me/totp/verify.rs:343` → `totp.rs:340`, once per skew step, so a panic 500s every TOTP verification), and the three RFC 6238 vector tests can only sample a 2^160 space. **The pilot's real risk is a proof about a drifted copy** — Verus needs its own `verus!{}` toolchain, so it verifies an out-of-workspace copy, and this project has already paid for that class (RFC 171 Q1's dead match arm). So a **drift check is a deliverable**, in `drift-scan.sh`, under RFC 182's no-pipe rule; if it cannot be built cheaply the honest verdict is **reject**. **And the verdict is comparative**: a 20-byte array is well within Kani's reach and Kani needs no copy, so the pilot must answer whether Verus buys anything Kani does not — **"reject Verus for this class, prefer Kani" is a success**, not a failed pilot. Number 182 skipped: no RFC 182 exists but a handoff directory already carries it. **RETURNED 2026-11-10, implementation report filed at `.git-exclude/review-request/183-verus-pilot-report.md`, awaiting review.** Verdict: **reject Verus for this class, prefer Kani** — both obligations discharged (`verus verification/totp_truncation.rs` → `3 verified, 0 errors`, two `by (bit_vector)` lemmas needed, neither obligation provable from the masks alone), the drift check built cheaply and was seen to fail then pass (forced one-character divergence → exit 1 naming both files → restored, `diff`-confirmed → exit 0), no production code touched. **Kani itself was not run**: `cargo install --locked kani-verifier` was blocked outright by this session's own sandbox permission policy, not skipped for cost — Q3 answered by reasoning instead, per the handoff's own fallback. All other gates unchanged: host **1,687/0/4** (12 lines), `migration_chain` **35**, `route-contracts-check.sh` exit 0 **All 195 routes**, route surface **195 pairs -- 0 added, 0 removed**, mdbook **82 pages**, Verus version unchanged (`0.2026.07.27.31579f0`). **Worker bundle is 893,667 B, not the handoff's own pre-`7a71462` baseline of 893,600 B** — the +67 B is the already-landed, already-disclosed RUSTSEC-2026-0459 `thiserror` bump, not anything this pilot's out-of-workspace `verification/` produced; flagged rather than silently substituted, and a pre-existing self-contradiction on this same figure in this cut's own 0.96.0 scope row (above) is surfaced in the report, not corrected here. ~2-2.5 hours against the five-day box. ✅ **REVIEWED 2026-11-10, ACCEPTED, `e124e4b`** — `.git-exclude/reviewed/183-verus-pilot-review.md`. Every figure reproduces independently: `3 verified, 0 errors` at the owner's own unchanged Verus version, both mask-weakenings fail (`0x7f`→`0xff` on the **postcondition**, `0x0f`→`0x1f` on a **bounds precondition** — one per obligation), region byte-identical (both sha256 `27017c36256f6371…`), production **0 bytes of diff** since `0.95.0`, forced divergence → exit 1, host **1,687/0/4** (12 lines), `migration_chain` **35**, route-contracts exit 0 **All 195 routes**, census **195 pairs — 0 added, 0 removed**, mdbook **82**. **The `exit 2` branch the report did not test, I did**: breaking production's anchor line gives exit 2 naming `found 0` — loud, not a silent skip, and it is the branch a refactor actually trips. **Three findings, none blocking, one mine.** (A) **`3 verified, 0 errors` does not witness obligation 2** — deleting the `ensures` entirely still prints `3 verified, 0 errors`; the count is *(number of `by (bit_vector)` blocks) + 1 for the function body*, so the report's explanation of the 3 is wrong, and the drift check compares only the marked region — a deleted postcondition passes green while the gate still says "the proof is about the code that actually runs". What actually witnesses both obligations is the weakening pair, which they ran. (B) **Q2's cost figures understate by ~24%** — 42/45/65 claimed vs **51/52/85** actual, 152 vs **188**; the direction *reinforces* the rejection, so no conclusion moves. (C) The check is wrapped in `if [[ -f "$VERUS_COPY" ]]`, so **deleting the copy makes the gate vanish silently**. **Verdict split at review**: "reject Verus for this class" is fully evidenced and accepted; **"prefer Kani" is a hypothesis, not a result** — `kani-verifier`'s install was refused by the implementer's own sandbox policy, so the comparative half is unevidenced and Q4 (`verus!{}`/`vstd` under `wasm32-unknown-unknown`) stays open by design. Recorded as open rather than left to harden into a decision nobody made. The Worker bundle is **`reviewed`, not re-measured** — `e124e4b` touches one Markdown file, one shell script and two files under `verification/`, which has no `Cargo.toml` and so is not a package at all (no `exclude` entry needed, unlike `fuzz/`), so the bundle is `7a71462`'s 893,667 B by construction |
| ~~0.95.0~~ | **minor** | ✅ **shipped 2026-11-10** — ✅ **REVIEWED 2026-11-10, accepted, `4607bba`** — every figure reproduces (host 1,687, route surface **195 pairs, 1 added**, `All 195 routes`, E4 `217 = 193 + 24 + 0`, E5 18, E6/E7 unchanged, bundle 893,546 B **+3,364** with both sha256 matching). **Two findings, and the first corrects my handoff.** (1) My handoff called the missing `AdminConsoleViewed` write *"a real missing record"* on the basis that its enum and string mapping are its only two occurrences — **but the code carried a dated comment saying "Intentionally unemitted: a decision not to audit, not a gap" (RFC 154), and I had counted grep hits instead of reading them.** The implementer found it and escalated rather than picking a side. **Git settles it in the handoff's favour for a reason neither of us had**: before `580eeba` the event was emitted from **eight or more sites**, `580eeba` deleted them all with the handler bodies, and RFC 154's back-fill came after and **rationalised a regression as a decision**. **Generalisation checked, not queued**: five other variants carry the same claim and `git log -S` shows **none was ever emitted**, so all five comments are accurate and this was the only wrong one — I was about to dispatch a cycle for a risk that does not exist. (2) **`render_export_form` renders no `csrf` field** while the export handler requires one, so **RFC 161 line 206's claim that the form carries it is false** — proven both ways, 400 from the reference form, 200 with 39 rows from the new one. **Incidental vindication: had this slice re-pointed the handler at the server view — the alternative §0 declined — the export button would have been broken on arrival.** Evidence terms drawn honestly by the implementer: the CSR component's rendering and interactions are **`unknown`**, not observed, since `trunk` cannot be installed; everything it depends on was driven over real HTTP. RFC 179 census **136 → 139**, reported not suppressed — **this screen ships unstyled, as the scope says** 
| ~~0.97.0~~ **shipped 2026-11-11** | **minor, earned** | **SCOPE, for the owner to review and authorize. Provisional until tagged** (RFC 181 §7.1). **CONTENTS CHANGED TWICE AT REVIEW — the owner reviewed this as slice 2 plus the date-range fix; review added two defects on 2026-11-10 and a third item on 2026-11-11** (the chain-status screen's **Japanese register** — the slice 2 handoff required it, the component shipped **8 Japanese literals against 44 English ones**, and *my review missed it by checking the one string that happened to be Japanese*; plus a one-line `limit = 0` clamp in the function round 2 added). `rfcs/handoffs/131-mockup-adoption-strategy/slice-2-register-handoff.md`, dispatched 2026-11-11. **The two from 2026-11-10 were**, both inside the same two surfaces and both stated here rather than absorbed quietly: the export's **50-row silent cap that reports `truncated=false`**, and the **"cold start" badge an operator sees after pressing verify-now** (one row, below). Dispatched 2026-11-10 as `rfcs/handoffs/131-mockup-adoption-strategy/slice-2-followup-handoff.md`. **Original contents**: **RFC 131 §0 slice 2 — chain status** (row below), plus **the export date-range defect this scoping found in shipped `0.95.0`** (row below). Nothing else is in flight. **Level: minor, earned** — it adds `GET /admin/console/audit/chain.json`, a new route surface. **Explicitly EXCLUDED, each with its reason**: **`operations_page`** — RFC 131 §0's parenthetical assigns it to *slice 2's cycle*, and **I am narrowing that deliberately, not quietly**: it is a second surface with its own dead reader (`CronRecord`) and its own already-registered `operations.json` that serves only a CSRF token, so it needs its own payload design and its own row; **`audit_page`'s 545-line deletion** — parity is **not** met, see its own row; **slices 3–6 and the Kani trial** — sequence. **Gate deltas it should produce** (pre-stated so growth does not read as failure): route surface **195 → 196, 1 added**; `route-contracts-check.sh` **195 → 196** with a new `route-contracts.md` row or E1 will say so; E3's scanned count and E4's `pub async fn` count each rise by one; **E5 18 → 19** (`chain.json` is a frontend-fetched `.json` URL); host tests rise; **backend dead-code warnings 8 → 7**, because `read_status` finally gets a caller; RFC 179 census rises and must be reported, not suppressed; bundle rises; level backstop reads **minor**. **A `patch claim` reading means the version was bumped wrongly — stop.** **Known risks**: `trunk` is still uninstallable, so every browser-side claim arrives `observed` or `unknown`, never `exercised`; **`read_status` has never run** — dead since `580eeba`, so its KV checkpoint and D1 tail reads execute for the first time; and **`POST …/audit/chain/verify` has never had a caller either** — no form renders it anywhere in the workspace, so its CSRF check and its 302 are exercised for the first time, the same shape RFC 141 C1-141 hardened an unreachable export route. **Beyond this cut, sequence-keyed** (RFC 181 §7.1): `operations_page`, then the Kani trial and `audit_page`'s deletion, then RFC 166 §3 and RFC 163, then slices 3–6 |
| in 0.97.0 | **minor** | **RFC 131 §0 slice 2 — chain status. DISPATCHED 2026-11-10**, `rfcs/handoffs/131-mockup-adoption-strategy/slice-2-chain-status-handoff.md` — carrying the export date-range fix (row below) as its second deliverable. The fourth of the six surfaces `580eeba` reduced to a bare shell. **Verified at scoping, not recalled**: `GET /admin/console/audit/chain` serves `operator_json_api::shell` and nothing else (`audit_chain.rs:36`), and the module already contains **`read_status`, 30 lines of finished data assembly with zero callers** — the compiler has said `function read_status is never used` on every build since, and nobody read it. So this slice is mostly **wiring**, not writing: add `GET /admin/console/audit/chain.json` calling that function (`AuditChainStatus` already derives `Serialize`), and a CSR component rendering the four blocks the dead template renders — summary, checkpoint, growth hint, verify-now form. **No i18n question here, unlike slice 1**: `audit_chain_status_page` makes **zero** catalog lookups and titles itself in English, so there is no locale coverage to lose — checked rather than assumed, because `audit_page` *did* use the catalog 18 times and the two cases differ. **Carries RFC 161 §6.3's two controls**, as slice 1 did: `ensure_role_allows(AdminAction::ViewConsole)` on both GETs and the `AdminConsoleViewed` audit write — `verify_now` already has the role check, the page does not. **The verify-now button is the interesting half**: it posts to a live, CSRF-hardened route that **nothing has ever posted to**, and a full re-walk is unbounded work on a Worker, so the handoff must ask what happens on a long chain rather than assume the 302 arrives. Level minor, earned — one new route surface. **RETURNED 2026-11-10, implementation report filed at `.git-exclude/review-request/131-slice2-chain-status-report.md`, awaiting review.** Both routes wired: `chain.json` serializes `AuditChainStatus` plus `csrf_token`; `page` switched off `operator_json_api::shell` onto `require_system_admin!` + a direct `leptos_html_shell` call (slice 1's shape), adding the role check and the best-effort `AdminConsoleViewed` write. The component replaces the stub with all 5 badge states and all 3 checkpoint-consistency states as pure, individually host-tested functions (+13 tests, **1,700/0/4**). **Driven over real HTTP for the first time either route has ever had a caller**: a genuinely cold local D1 (fresh `--persist-to`, not the project's long-running one) showed "no runs yet" / cold-start checkpoint; `POST .../verify` on it returned a real 302 and flipped the status to "✓ chain valid"; the same POST against the project's 268-row accumulated chain moved its checkpoint 211→268 with no timeout, so no finding against the unbounded-work stop condition at this chain length. **One prediction in this row's own text did not hold**: E3's scanned count did **not** rise — checked against the script, it only counts `server`-rendering routes and both of this slice's are `client`/`n/a`, so E4 (217→218) was always the one that would move, not E3. **A second, unrelated documentation gap found incidentally, not fixed**: `route-contracts.md`'s `audit_chain_verified` audit-kind claim for the verify route has no backing `EventKind` at all — `verify_now` writes no audit event — left for review, same discipline as the export-date-range finding below. Gates: route surface **196 pairs, 1 added**; E5 **19**; backend warnings **7** (`read_status` resolved); mdbook **82**; bundle **893,683 → 897,872 B gzip, +4,189 B**, entirely in the wasm; RFC 179 census not reproduced against the official 139 (still `trunk`-blocked) but a literal-grep lower bound moved **125 → 128** (+3: `badge--success`, `badge--danger`, `warning`). ✅ **REVIEWED 2026-11-10, ACCEPTED, `43fc7da`** — `.git-exclude/reviewed/131-slice2-chain-status-review.md`. **Every figure reproduces** (host 1,700/0/4 and 12 lines, E4 218 = 194 (183+11) + 24 + 0, E5 19, All 196 routes, 196 pairs — 1 added, backend warnings 7, `migration_chain` 35, drift-scan clean). **Their correction of my E3 prediction is right** — `route-contracts-check.sh:418` selects on `rendering == "server"`. **Evidence quality worth recording**: `parse_rfc3339_to_unix` was checked against `wasm32`+`csr` *before* being relied on; a second throwaway worker with a genuinely empty D1 exercised the cold-start state instead of arguing it; and they caught their own first export comparison returning 50 rows **both** times as coincidence, by reading the returned timestamps before concluding. **Bundle not re-verified at review**, deliberately — two more changes land in this same cut, so the only figure that matters is measured after the version bump. **Both their findings confirmed and both generalised** into their own rows; the cut is held for the two defects review found |
| in 0.97.0 | **patch-shaped, shipping inside a minor** | **The audit export silently drops the date range an operator set — found 2026-11-10 while scoping slice 2, live in shipped `0.95.0`.** `crates/frontend/src/pages/operator/audit.rs:246-252` renders exactly three hidden fields — `csrf`, `subject`, `event` — and `audit_export.rs:55-56` reads **`since` and `until`** as Unix seconds. The replaced template's own export form sent five (`subject`/`event`/`since`/`until`/`format`). So an operator who filters to a period, sees that table, and clicks **Export CSV** downloads **everything**, with no indication the period was dropped — and the export's own audit record builds `filter=` from `event_exact` only, so the record does not show it either. **Squarely the owner's philosophy**: a control that is shown, accepted, and then ignored is the definition of a UI that misleads. **And the miss is mine**: slice 1's report parity table claimed the CSR export form carries *"the same four hidden fields plus `csrf`"*, which is false, and I accepted it and signed the tag on it. Fix: convert the two RFC 3339 filter inputs to Unix seconds into `since`/`until` hidden fields, with a host test over the conversion and an exercised export whose row count differs from the unfiltered one. **Not released separately** — slice 2 is the cut in front of it and this is small; a patch argument exists for the pair and is not being made. **RETURNED 2026-11-10, filed with slice 2's report at `.git-exclude/review-request/131-slice2-chain-status-report.md`.** Fixed via the existing `parse_rfc3339_to_unix` (confirmed to compile for `wasm32-unknown-unknown` under `csr` before relying on it — the §6 stop condition did not fire), no second parser. **Exercised over real HTTP against the project's 268-row accumulated audit log, not just asserted to render**: an unfiltered export returned 50 rows (the export's own default cap); a `since`-narrowed export returned 11 from the same data; `until` checked independently too. First attempt picked a `since` cutoff that still left all 50 capped rows inside the window, so both exports returned 50 by coincidence of the row cap rather than the filter doing nothing — caught by reading the returned rows' own timestamps before concluding anything, then re-run with a tighter cutoff that moved the count |
| after 0.97.0 | patch | **`audit_page`'s 545 lines stay until parity is real — and parity was claimed, not met.** RFC 131 R4 says each slice deletes its template; `0.95.0` deferred the deletion to review, which was right. Reviewing it at 0.97.0 scoping found **two gaps, not zero**: the export form's missing `since`/`until` (fixed in 0.97.0, row above), and **18 catalog lookups replaced by 26 hardcoded Japanese literals**, so that one screen lost `Locale::En` coverage the template had. The second is not slice 1's invention — **no CSR page under `pages/` has ever used the catalog** (`clients`, `console`, `tenancy` are all zero) while RFC 180's imported `components/` all do — which makes it a convention split to decide, not a regression to pin on one slice. **So this row is blocked on the locale question below, not on more work.** Once that is answered, the deletion is a deletion: zero callers, one `pub use` in `admin.rs:37`, and four doc-comment references in the CSR replacement that must be re-pointed at a git revision rather than a deleted path |
| ~~needs the owner's decision~~ **ANSWERED 2026-11-11** | — | **Is the operator console localised, or Japanese-only? — localised. The owner: *"Multilanguage support is required."* Carried by RFC 185 (row below); and the second option this row offered was never the owner's to be offered — ADR-013 deferred admin i18n, it never refused it.** Original text: **Is the operator console localised, or Japanese-only?** The catalog has **`Ja` and `En`**, 212 keys, and ADR-013/RFC 107/111 built the machinery. But every CSR page hardcodes Japanese (26 literals in the audit browser alone, citing *「ADR-013 準拠: 日本語のみ」*), while RFC 180's ten imported components all call `lookup`. The CSR migration therefore drops `En` from each surface it touches, one slice at a time, and **four slices remain**. This is a product decision, not a refactor: either the pages adopt the catalog with a fixed locale (no switcher — RFC 180 already barred `LocaleToggle`), or Japanese-only is written down as the operator console's documented policy and the 18 orphaned keys are retired. **Deciding it before slices 3–6 is cheaper than after**, and it gates `audit_page`'s deletion above. Not scoped into a release until answered |
| after 0.97.0 | patch | **`cargo check` emits 13 warnings across three crates and nothing fails — and 8 of them are a census of exactly this programme's debt.** Measured 2026-11-10: `cesauth-backend` 8 (`read_status`; `CronRecord`; and **six** in `tenancy_console/overview.rs` — `CountRow`, `StatusCountRow`, `PlanRow`, `read_counts`, `scalar_count`, `read_plan_breakdown`), `cesauth-frontend` 4, `cesauth-core` 1. Every one of the eight is a finished reader or row type left uncalled by `580eeba`, including the whole of the **operator tenancy console** RFC 131 §0 says *"has the same shape … and not yet scoped"*. **The compiler has been printing the backlog on every build.** Two things, not one: deny `dead_code` (or allow-with-reason, per site) so the count cannot grow unobserved — the twelfth instance of a documented expectation with no gate — and clear `core`/`frontend`'s `unused_imports`, which the row above already names. Keyed after 0.97.0 because slice 2 removes one of the eight on its own |
| in 0.97.0 | **patch-shaped, shipping inside a minor** | **The audit export silently returns 50 rows and records `truncated=false` — found 2026-11-10 at slice 2's review, by chasing one wrong clause in its own evidence table.** The report called 50 *"the export's own default row cap"*; that cap is **10,000**. The real chain: the handler reads `limit` from the **form** (`audit_export.rs:47-49`), the CSR form sends no `limit`, `AuditQuery`'s derived `Default` leaves it `None`, and `CloudflareAuditQuerySource::search` applies its own **`DEFAULT_LIMIT = 50`** (`admin/audit_query.rs:40`, documented as the *admin overview's* page size). `export_audit` then computes `truncated = 50 > 10_000` → **false**, so `x-cesauth-export-truncated` is unset and the `AuditExported` record asserts nothing was dropped. **A 268-row log exports as 50 rows, in a file that looks complete, with an audit record denying the omission** — strictly worse than the date-range defect in the same form, true since RFC 109, and unreachable until `0.95.0` rendered the first working form. Fixed **in the handler, not the form**, so the cap lives in one place and `truncated` means something again. **Carries the second review defect**: after a verify-now, `render_checkpoint` renders `checkpoint_consistent: None` as **"cold start — no cross-check"** on a chain that *has* a checkpoint — `verifier.rs:151` states a full re-walk *skips* the cross-check by design, so the verifier is right and the label is wrong, and `checkpoint_seq.is_some()` distinguishes the two causes. The template has the same bug, so this is a deliberate improvement over the specification, not a parity gap. **RETURNED 2026-11-10, filed as §9 of `.git-exclude/review-request/131-slice2-chain-status-report.md`.** Both fixed. **The literal instruction — default `limit` to exactly `max_rows` — does not work and was caught before relying on it**: that leaves the query unable to ever return more than `max_rows` rows, so `export_audit`'s own `rows.len() > max_rows` can never be true and `truncated` would have stayed false even when rows were genuinely cut, reproducing the defect one layer down. Fixed by defaulting to **`max_rows + 1`** instead — `export_audit`'s `.take(max_rows)` still bounds the exported content, only the truncation signal changes. **Driven over real HTTP against 276 accumulated rows**: unfiltered export now returns all 276 (not 50), `truncated` absent, record agreeing; `AUDIT_EXPORT_MAX_ROWS=5` (`wrangler dev --var`) produces exactly 5 rows, header `true`, record `rows=5 truncated=true` — the path the followup said had never been exercised. The checkpoint label fix (`consistency_badge` now takes `checkpoint_seq` too) re-verified against the exact live shape the review itself read off (`checkpoint_seq: 268, last_run_checkpoint_match: null`) — now renders "not applicable", not "cold start". Gates unchanged (host 1,700→**1,708**/0/4, +8 tests; everything else — route surface, E3–E7, warnings, mdbook — identical, no route or doc touched this cycle); bundle **897,872 → 897,905 B** (+33 B), still pre-version-bump at `0.96.0` in `Cargo.toml`, same disclosed limitation as slice 2's own figure. **A third, larger finding, not fixed, not asked for**: found while back in this exact file — the original slice 2 handoff's own resolved decision required this component's strings to be Japanese "matching every other CSR page," explicitly barring the old template's English from leaking in, and **the whole component shipped in English anyway**, missed by both the implementation and the review. This followup's own §2 wording ("write that, in the component's own Japanese register") assumes a register that does not exist. Kept the new label in the file's current (wrong) English for internal consistency rather than writing one Japanese string into an English file or unilaterally localizing the whole component — surfaced in full rather than quietly worked around; sizing and scheduling a fix is the owner's call, not folded into this cut. ✅ **BOTH FIXED, REVIEWED 2026-11-11, ACCEPTED, `32c50b9`** — `.git-exclude/reviewed/131-slice2-followup-review.md`. **My written instruction was wrong and the implementer caught it by driving the evidence case rather than trusting the handoff**: *"default `limit` to `max_rows`"* would have reproduced the defect one layer down, because a query capped at exactly `max_rows` makes `rows.len() > max_rows` unsatisfiable, so a genuinely cut export would still have reported `truncated=false`. Fixed as **`max_rows + 1`** — `export_audit`'s own `.take(max_rows)` still bounds the file, so the `+1` changes only whether the flag that follows is true. Verified: unfiltered export returns all **276** rows with `truncated=false`; `AUDIT_EXPORT_MAX_ROWS=5` returns **5** with the header set and the record agreeing — **the truncation path exercised for the first time**. `consistency_badge` now takes `checkpoint_seq`, its regression test asserting `(Some(268), None)` does **not** read as a cold start. Host **1,708/0/4** (+8); route gates, surface census, warnings and mdbook all unchanged and re-verified. **Their register finding is accepted as a cut item, not a row** — next row |
| in 0.97.0 | **patch-shaped, shipping inside a minor** | **The chain-status screen is Japanese at the edges and English in the middle — surfaced by the implementer 2026-11-11, and my review had missed it.** Measured at review: **8 Japanese literals against 44 multi-word English ones** in `pages/operator/audit_chain.rs`. Japanese covers only the chrome (title, `← 監査ログ`, loading, the two error messages); every badge, table row header, section heading and the verify-now copy is English, copied from the old template — **exactly what the slice 2 handoff's §2 forbade**: *"do not translate the template's English into the component."* **My review miss is a shape I have recorded twice**: the parity check read *"nav back — identical register"*, which was the one string that happened to be Japanese, and I generalised from it. The cost is the worst of both choices — more confusing than either consistent answer, and the only CSR page like it (`clients`, `console`, `tenancy` and slice 1's `audit` are all Japanese). **Fixed now rather than scheduled, against the implementer's own reasonable suggestion to row it**: this is the screen `0.97.0` exists to add, and its release note would otherwise claim a parity that does not hold. **It does not pre-empt the open locale decision** — Japanese is correct under both answers, so doing it now is wasted only if nothing is ever decided. **Carries one line**: `resolve_export_limit(Some("0"), _)` yields `limit = Some(0)` — an empty export reporting `truncated = 0 > max_rows` → **false** — and `max_rows.saturating_add(1) as u32` wraps to **0** at `u32::MAX`, **1** at `2^32`. Low severity (an empty file is noticeable in a way 50 of 276 was not); folded in only because it is the third instance of this shape inside the one function round 2 added. **RETURNED 2026-11-11, filed as §10 of `.git-exclude/review-request/131-slice2-chain-status-report.md`.** Translated every operator-facing string — all 5 status badges, all 3 consistency badges, every table row header, section headings, growth hint, checkpoint explanation, verify-now copy — into the same register `console.rs`/`tenancy.rs`/`clients.rs` already use; `chain_hash`/`seq` kept English deliberately, as data/API identifiers. **Census, before and after**: 13 distinct multi-word English prose literals (plus the 6 `badge badge--*` CSS-class values, unchanged) go to **zero** after — what remains is exactly the deliberate exceptions, `classify_status`'s internal error tokens (English, never shown — the same shape slice 1's own `audit.rs` uses), one doc-comment quoting the phrase, one test diagnostic message. 14 host tests updated to the Japanese strings rather than loosened, including the regression test kept exactly as asked: `consistency_badge(Some(268), None)` must not contain `初回実行`. `resolve_export_limit` now floors to 1 and uses `u32::try_from(..).unwrap_or(u32::MAX)` instead of `as` — 2 new host tests, `Some("0")` → `Some(1)`, `u32::MAX` → `Some(u32::MAX)`. Gates: host **1,710/0/4** (+2, both in `audit_export::tests`); route gates, surface census, warnings, mdbook all unchanged, re-verified; bundle **897,905 → 897,908 B** (+3 B, longer UTF-8 Japanese literals), still pre-version-bump at `0.96.0`. ✅ **REVIEWED 2026-11-11, ACCEPTED, `b498503`** — `.git-exclude/reviewed/131-slice2-register-review.md`. **Register measured the same way the defect was**: Japanese literals **8 → 47**, multi-word ASCII **44 → 11**, and **all 11 confirmed non-operator-facing** — four are my own regex catching multi-line code spill, one is a test assertion message, and the rest are internal error tokens that are *inputs* to `error_message`, which renders Japanese (`:166` renders it, `:269` asserts it). `chain_hash`/`seq` kept English as data identifiers, as asked. Both `resolve_export_limit` edge cases closed as specified. Host **1,710/0/4**; all other gates identical and re-verified. **Bundle measured after the version bump at the cut: 897,801 B** (887,101 wasm + 10,700 `shim.js`), sha256 `f738af3f010b7803` / `41137a86c20ebe74` — **104 B below** this row's pre-bump figure, which is exactly why the measurement of record is taken after the bump. **Three rounds, all accepted; cut released** |
| after 0.97.0 | patch | **15 of the 42 audit kinds `route-contracts.md` claims are produced nowhere in the code, and that column has no gate.** Measured 2026-11-10 against `EventKind`'s own string mapping. The dev team found one (`audit_chain_verified`, for the operator-triggered re-walk, which writes **no** audit event at all); the class is 15. **Partitioned only as far as actually checked**: **9 look like stale renames**, matched by substring (`bucket_verified`→`admin_bucket_safety_verified`, `totp_enrolled`→`mfa_enrolled`, `totp_disabled`→`mfa_disabled`, `totp_recovered`→`mfa_recovery_code_used`, `anonymous_session_started`→`anonymous_created`, `anonymous_session_promoted`→`anonymous_promoted`, `admin_token_minted`→`admin_token_created`, `user_created`→`admin_user_created`, `threshold_set`→`admin_threshold_updated`) — those routes *are* audited and the document is stale; **6 have no match** (`audit_chain_verified`, `config_applied`, `config_edited`, `passkey_registered`, `role_assignment_created`, `role_assignment_deleted`), of which **exactly 1 was verified in its handler — sampled 1 of 6, not ruled out**. **The gate that exists checks that routes are *documented*, never that a row's claim is *true*** — in the one file every route gate reads. A ~20-line comparison closes it. Whether `verify_now` should audit at all is a separate decision |
| after 0.97.0 | patch | **Even a correctly-detected export truncation is announced only to a reader who is not there.** `audit_export.rs:97-99` sets `x-cesauth-export-truncated: true` — a **response header**, which a browser download discards, and the form POST is the only path a human uses. `core/src/admin/service/audit_export.rs:52` says *"The caller should surface"* it; the caller surfaces it where nobody looks. **"Surfaced" must name its reader**: an operator who downloads a short file still has no way to learn why it was short. Distinct from the 50-row row above — that one is the cap being wrong, this one is the signal being invisible even once the cap is right. Needs a UI decision (a `fetch` can read the header; a form POST is a navigation), so not a one-liner |
| after 0.97.0 | patch | **`rust-version = "1.85"` has never been verified for any crate, and `0.96.0`'s advisory fix made it false for one.** Raised by the **localcache** team 2026-11-10 (`.git-exclude/upstream/localcache/receive/localcache-to-cesauth-2026-11-10.md` — they wrote RUSTSEC-2026-0459 itself, and confirmed our analysis and fix) and **verified here, with their mechanism corrected**: `rusqlite 0.41.1` declares `rust_version = 1.89.0` and `libsqlite3-sys 0.39.1` declares `1.88.0`, against the workspace's declared **1.85**. But `crates/migrate-test/Cargo.toml` is **the only member that does not carry `rust-version.workspace = true`** — every other crate has it on line 11 — so that crate never claimed 1.85 at all, **by omission rather than by decision**. **The larger finding is that no CI job builds on 1.85**: `rust-toolchain.toml` pins 1.98.1 and nothing tests the declared minimum, so `rust-version` has been neither true nor false, just declared. Decide whether 1.85 is a real promise (then gate it, and `migrate-test`'s omission becomes a decision to write down) or drop the declaration. Nothing is broken today: every crate is `publish = false` and builds on the pinned toolchain |
| **after 0.98.0, before RFC 131 slice 3** | **minor** | **RFC 185 — multilanguage is required, and the CSR app has no locale input at all. ACCEPTED 2026-11-11**, `rfcs/accepted/185-multilanguage-is-required-and-the-csr-app-has-no-locale-at-all.md`. **Dispatches as §5.1 plumbing + §5.2 gate first** (one cut), then §5.3's **177** literals per screen — the gate before the conversion, so the backlog cannot grow while it is being paid down. **§5.5 stays open and does not block**: whether `En` is the second locale or more are wanted, and ADR-013's own Q1 (a `/me/preferences` override outranking `Accept-Language`) goes live the moment users have a choice. `Locale` is a **closed enum requiring a recompile per locale** by deliberate ADR-013 design, which is a real constraint if the answer is "several". The owner: *"Multilanguage support is required. Excuse me but I did not know of the 'Japanese-only written down as policy'."* **And they were right not to recognise it — it was never a policy.** ADR-013's **out-of-scope** list defers admin i18n to *"i18n-3 territory **if/when demand surfaces**"*, decided because nothing was deployed; the owner has now supplied the demand, which is the condition the ADR wrote. **The deferral hardened into law by citation**: RFC 072 calls it a *constitution* and derives a permanent `<html lang="ja">` from it, 078 calls it an *i18n contract* whose violation is English appearing at all, 073/077/105/106/109/113 all cite it, `operator_shell.rs:9` attributes it to **RFC 034** — which is *introspect handler wiring* and says nothing about locale — and **my own slice 2 handoff wrote it as a "resolved decision — do not re-open"**. Nine documents, none of them the decision. **Measured, and the RFC's own first figures were wrong — corrected 2026-11-11 at dispatch scoping, commands in the handoff**: `pages/` holds **177** non-test Japanese literals across **5 of 18 files** and **0** `lookup()` calls (the RFC said 175; recounted excluding `#[cfg(test)]` bodies and comment lines). `components/` is **0** non-test — its 4 are `auth_shell.rs` test assertions, and the RFC's table read them as production literals, while `components/` (54 lookups), `admin/` (18) and `templates/` (63) all use the catalog — so every RFC 131 slice converts a catalog-using template into a page that cannot consult it, and **four slices remain**. `leptos_html_shell(_req, _env, title, lang)` **ignores the request** and takes a hardcoded `lang`: `"en"` at 7 sites, `"ja"` at 3; `resolve_locale` is never called from it, and it is called at **8** sites in **4** files, not the 18 the RFC claimed — **18 is `frontend/src/admin`'s `lookup(` count, which I conflated with it**. **And the RFC's headline is wrong too**: `app.rs:64`'s `mounted_locale()` already reads `document.documentElement.lang` through `Locale::from_primary_subtag` and **has no caller** — its own doc comment says so. Third uncalled-reader in three releases, and invisible to the compiler because it is `pub`. Components accept a `Locale` prop that is always `default()`/`Ja`. **Ordering is the proposal**: plumbing **plus a gate** before slice 3, then the 175 converted per screen — the other order buys four more slices of debt. Also closes a non-policy defect: `<html lang>` is a literal unrelated to the requester, which drives screen-reader pronunciation. Evidence term `reviewed`, not exercised |
| ~~0.99.0~~ **shipped 2026-11-11** | **minor** | **✅ SHIPPED — tag `0.99.0` on `f70339f`, authorized by the owner, signed and `verified: true` on both the commit and the tag object. CI green at both levels: 14/14 release workflows, matching the manifest's `release` array exactly, and 15/15 check runs.** **✅ ROUND 1 REVIEWED 2026-11-11, ACCEPTED, no round 2, `ee529cf`.** Everything asked for landed; evidence is real command output; every figure reproduces independently. **They found two things the dispatch did not predict** — `operator_shell.rs` cited RFC 034 for the locale policy in **two** places, not the one the handoff named, and the class-name exclusion wrongly drops two genuine English sentences in `admin/safety.rs` — and **enumerated that blind-spot class rather than sampling it**: exactly four literals repo-wide are excluded, two real CSS class names and those two sentences. **The report drove two of T1's four hard-fail conditions; I drove the other two at review** — an unlisted new file the matcher hits (exit 1, *"NO ceiling entry … new file, must be added"*) and a ceiling naming a vanished file (exit 1, stale) — so all four fire. Gates: host **1,722/0/4** across 12 lines (+1); route-contracts exit 0 with **every** 0.98.0 figure identical; drift-scan clean, 10 sections, **105 files scanned, 16 hit, 18 ceiling entries summing to 210**; warnings unchanged 8/1. Bundle **899,809 B** = 889,110 wasm + 10,699 shim.js, sha256 `96a946db80b0fac6` / `0c6afb7f5732615e`, **+189 B** over 0.98.0 — and shim.js is **the same 10,699 B with different bytes**, which is why the sha is recorded. **Three findings at review, all mine, all new scope** (rows below): the gate's reach is smaller than my own handoff claimed, the server templates barely use the catalog at all, and there are 15 hardcoded `lang` attributes inside the frontend that D1 never considered. Review: `.git-exclude/reviewed/185-gate-type-and-record-review.md`. Original scope follows. **RFC 185 cut 1 — the gate, the type, and the record. DISPATCHED 2026-11-11**, `rfcs/handoffs/185-multilanguage-is-required/gate-type-and-record-handoff.md`. **SCOPE: §5.2 + the true half of §5.1 + §5.4, and nothing else**, for the owner to review and authorize; provisional until tagged (RFC 181 §7.1). **§5.1's flip is deliberately NOT in it, and that is a correction to the RFC I wrote** (amended in place, dated): §5.1 said the shell should negotiate `<html lang>` from the request, and applied today that would *replace a truthful hardcoded value with a lying negotiated one* on all 10 shell surfaces — every CSR screen is monolingual, so `lang` can only tell the truth while it names the language the content is actually in. **No surface can honestly negotiate until §5.3 converts it**, so the flip moves into §5.3, per screen, in the same commit as that screen's conversion. What ships instead: (a) **the gate** — a new natural-language literal in `pages/`/`components/`/`admin/`/`templates/` non-test code fails the build, baselined by a **per-file descending ceiling** (18 numbers that can only go down) rather than a 212-entry exemption list, with the stale-entry hard failure `E6_BEARER_LEGACY_EXEMPT` already has — a ceiling above the real count must be lowered or the gate rots. **The matcher catches English as well as Japanese**, which is how the scoping found that `components/` — the scope RFC 185 held up as the one doing it right — carries **12** hardcoded English strings, and that `pages/` is **11** files and **198** literals (177 CJK + **21 English**), not 5 files and 175: **the RFC counted Japanese only, so by construction it could not see English.** Frontend total **212**; (b) **the type** — `leptos_html_shell`'s `lang: &str` becomes `lang: Locale`, so a call site cannot emit a tag no catalog locale corresponds to and `mounted_locale`'s parse and the shell's emission share one vocabulary by construction, with a round-trip test; (c) **the two literals that actually render cleared** — `templates/security_center.rs:307`'s `aria-label="セッション {sid}"` and `templates/totp.rs:191`'s `gate_legend = "保存確認"`, both in functions where `locale` is already in scope and every neighbouring string goes through `lookup(…, locale)`, the second carrying a comment excusing itself. **`components/`'s 12 are deliberately NOT localised here**: `grep` finds **zero mount sites** for all five affected files — `OperatorShell` and `TenantAdminShell` included — so they render nowhere, and converting dormant code is RFC 131 R3's work done blind. They are baselined by ceiling instead; (d) **the record** (§5.4) — ADR-013 amended with the owner's 2026-11-11 decision and the i18n-3 deferral closed, `operator_shell.rs:9`'s citation of **RFC 034** corrected (it is *introspect handler wiring*), RFC 072's "constitution" noted as a scope exclusion. **`security_center.rs:307` upgrades §4 from `reviewed` to a named instance**: an `aria-label` hardcoded in Japanese on a surface that *does* negotiate, so an `en` screen reader announces it in Japanese — and it is one of only **two** natural-language literals in the whole frontend that both render today and are wrong. **Gate deltas**: route surface **197, 0 added, 0 removed** — a non-zero delta means the cut grew and must stop; host tests up by the round-trip and ceiling tests; backstop reads **minor**. **Level: minor** — a patch argument exists (no route, no behaviour change, `publish = false` throughout) and is refused: a new CI gate changes what contributors must satisfy, which `rfcs/handoffs/TEMPLATE.md` names as disqualifying, and the record correction reverses a rule nine documents stated as settled. ✅ **RETURNED 2026-11-11** — all six tasks landed: the gate (18-row per-file ceiling, matcher N reproduced exactly against the live tree — 105 files scanned, 16 hit, confirmed against the real gate function not a re-implementation of it), the type (`lang: Locale`, all ten F5 call sites + two `shell()` wrappers, unchanged values), the two live literals replaced with catalog keys in both locales (both completeness mechanisms updated, per T3's own warning), the round-trip test, and the record (ADR-013, `operator_shell.rs` — **two** wrong RFC 034 citations found and fixed, not the one the handoff named — and RFC 072). **All three required fires/does-not-fire pairs driven for real**: over-ceiling Japanese, over-ceiling English (clause (b)'s own new half), and D5's staleness check on the exact T3 transition (ceiling 1/actual 0 → red; ceiling 0/actual 0 → green). **G1 found one more matcher blind spot than the handoff named**: `admin/safety.rs`'s two genuine English sentences are wrongly excluded by the class-name heuristic (an all-lowercase, punctuation-free sentence reads as a CSS class list) — not fixed, per §7's bar on widening the matcher this cut; reported for a future row. **One deviation from §9's literal assertion wording**, reported rather than silently reconciled: `mounted_locale` now appears on 3 lines, not 1 — the 2 new ones are explanatory prose in doc comments, not calls; `grep "mounted_locale("` still finds exactly one real site. Gates: host tests 1,721→1,722 (+1, the round-trip test only — T3's new keys are consumed by existing completeness tests); route surface unchanged (0 added, 0 removed, as required); frontend/core warnings unchanged (8/1); backend wasm32 + csr wasm32 checks both clean; clippy/deny/audit all exit 0. Report: `.git-exclude/review-request/185-gate-type-and-record-report.md` |
| after 0.99.0 | patch | **27 natural-language `<title>` literals reach the shell, and no gate sees them.** Measured 2026-11-11: 8 at the `leptos_html_shell` call sites, 19 more at the `operator_json_api::shell` / `tenant_admin::json_api::shell` wrappers — 11 JA, 8 EN, 4 of them `format!` with a tenant display name interpolated. They are outside §5.2's scope by construction (the gate watches `crates/frontend`, these are in `crates/backend/src/routes`), so §5.3 pays down the body of a screen while its `<title>` stays pinned. Belongs with §5.3's per-screen conversion, not before it: a title is a `MessageKey` the same way the body's strings are, and the `format!` four need a key with an interpolation slot |
| after 0.99.0 | patch | **The whole of `components/` is dormant, both shells included, and it holds 12 hardcoded English strings nobody has seen.** Measured 2026-11-11 while scoping RFC 185: `grep -rn "<AuthShell\|<OperatorShell\|<TenantAdminShell\|<ConfirmDialog\|<DensityToggle\|<RoleImpact"` finds **zero** mount sites outside `components/` itself — so RFC 179's *"all 17 imported primitives have zero call sites"* understates it: **the two shells have none either**, and RFC 180's 54 catalog calls have never executed. Three of the twelve matter beyond the count. `operator_shell.rs:108` is **`"Safety"`, one English word in the sidebar**, between ten `lookup(…, LOCALE)` siblings, in the shell whose module doc declares the console Japanese-only — the slice-2 register defect, imported and accepted at RFC 180 review. `tenant_admin_shell.rs:126-130` is **mixed-language by construction**: `"Read-only"` then `{lookup(AuditorRoleReadOnly, locale)}` then `" Only the Audit section is accessible."` inside one `role="status"`, so a `ja` request renders English-Japanese-English. And `tenant_admin_shell.rs:160` labels the `/subscription` route **`"Settings"`**. `components/domain/role_impact.rs` is a fourth, different problem: it composes a sentence from `"Grant "` `{role}` `" to "` `{subject}` `" for "` `{scope}` `"."`, and **no assignment of translations to those fragments yields correct Japanese** — the verb goes last — so it needs one key with placeholders, not a `lookup` substitution. **Nobody can see any of it**, which is why 0.99.0 baselines it by ceiling rather than converting it blind; it is RFC 131 R3's to fix when R3 mounts them, and the ceiling is what stops it growing meanwhile |
| **before RFC 131 slice 3** | patch | **F-C — there are 15 hardcoded `lang` attributes inside the frontend, and the §5.3 flip is two edits per screen, not one.** Found at RFC 185 round 1 review; `grep -rn 'lang="' --include="*.rs" crates/frontend/src`. **12 are `<main lang="ja">` on live, routed CSR operator screens** — `console.rs` ×7, `tenancy.rs` ×3, `audit.rs`, `audit_chain.rs`, `clients.rs`, every component routed in `app.rs`. **Flipping a converted screen's `<html lang>` while leaving `<main lang="ja">` inside it leaves an element-level override that wins for that whole subtree**: the document would claim English and every word of content would still be announced as Japanese — strictly worse than today's truthful literal, which is the same trap D1 was written to avoid and which D1 missed because it only ever looked at the shell. The other **3 are `<html lang="ja">` in the server-rendered frames** (`admin/frame.rs:133`, `tenancy_console/frame.rs:102`, `tenant_admin/frame.rs:153`) — exactly the markup rule RFC 072 `:96` derived from the deferral, all three holding a `Locale` they ignore for `lang`, while `templates/chrome.rs:320` next door does it correctly as `lang="{lang}"`. **Their reachability is unmeasured and must not be assumed**: `safety_page` turned out to have zero live callers, documented at `routes/admin/console/safety.rs:30-48`, so each frame needs the same call-site check before any claim about users. **This row belongs in §5.3's handoff, not discovered during slice 3** |
| after 0.99.0 | patch | **F-A — the i18n gate's reach is smaller than my own handoff claimed, and the form it misses is the dominant one.** The handoff's §1 says *"a natural-language literal anywhere in `crates/frontend/src` fails the build"* and its F2 named the false-negative class as *"an English `attr:title`, an `aria-label`, a helper's return"*. **It left out every string inside a `format!` raw-string HTML template** — which is how `admin/`, `tenancy_console/`, `tenant_admin/` and most of `templates/` are written, so clause (b) sees nothing there and clause (a) sees only Japanese. **Honest wording, to be used from here**: the gate bounds the **Japanese** debt exactly, in any literal, in all six directories; it bounds the **English** debt only where a literal is a standalone `view!` text child, i.e. `pages/` and `components/`. **Third appearance of this exact blind spot in these exact directories** — the row above on the stylesheet census already records *"these directories write `class="…"` escaped inside `format!` strings (31 sites), which the matcher used for the CSR census cannot see at all"*, and I wrote F2 without re-reading it. Widening clause (b) to reach `format!` templates needs its own measured hit list first (the G1 discipline), which is why it is a row and not a patch to the gate. **UPGRADED 2026-11-11 from a described limitation to a demonstrated one, on the first screen converted after the gate shipped.** `pages/operator/audit.rs:321` is `<th scope="col">"Seq"</th>` — English, in a `<th>`, on a screen the gate certifies at **`cjk 0 + en 0`** against a ceiling of 0. Clause (b) requires the literal to be the entire trimmed content of its line, and that one shares its line with its own tags. **So "converted" cannot be inferred from a ceiling of 0, and every future screen's 0 is a weaker claim than it reads** — which is the generalisation worth carrying, not the one literal (that one is being wired to `AuditViewerColSeq` in screen 1 round 2) |
| after 0.99.0 | patch | **F-B — 48 of 55 server-template files make zero catalog calls, so RFC 185 §3 is wrong a third way.** Measured at round 1 review with `grep -c 'lookup(' ` per file. `admin/` has **11** files and exactly **one** uses the catalog — `audit.rs`, holding all 18 of the lookups §3 credited to the whole directory. **All 21 `tenancy_console/` files use none.** **16 of 19 `tenant_admin/` use none.** Only `templates/` is genuinely catalog-driven, 4 of 5. So §3's conclusion *"the catalog is used everywhere except the screens the project is actively migrating to"* is false for the server templates too: A7 corrected it for English in `components/`, and there the catalog is the **exception**, not the rule. **Their absolute size is unmeasured**, because the matcher cannot see them (F-A) — so this row is blocked on F-A, and the number must be measured before anyone scopes the conversion. Note `admin/frame.rs` threads a `Locale` into a page with 0 lookups, which is the shape that makes the figure easy to misread |
| after 0.99.0 | patch | **Two one-line documentation inaccuracies from the 0.99.0 cut, recorded rather than fixed in a round 2.** ADR-013's new amendment says no new literal may land in *"`pages/` or `components/`"* while the gate scans six directories — understated, though per F-A closer to the practical truth than the gate's own stated scope. And the new `drift-scan.sh` section's header comment calls the table *"eighteen numbers"*, a prose count that goes stale on the first conversion; it should name the array instead of its current length. Also fold in the corrected form of §9's assertion 2, which was mine and was written as a line count over a word rather than the property it checked: `grep -rn "mounted_locale(" --include="*.rs" crates/ | grep -vcP '^\S+:\d+:\s*(//|///)'` → expect 1 |
| after 0.99.0 | patch | **The architect's CI waiter could declare a cut green before GitHub had created every check run, and on `884f92c` it did.** Found 2026-11-11 at the 0.99.0 cut. The project's **14** is the release-***workflow*** count — `.github/release-gate-manifest.json`'s `release` array, 14 entries, `fuzz.yml` declared off the release path with a reason — and every "CI 14/14 green" claim in this file, in RFC 170 and in the handoffs is that count and is correct. But a release commit produces **15 check runs**, because `worker-build.yml` emits two jobs (`worker-build` and `runtime-smoke`, `:30` and `:90`). The waiter polled check runs and settled on `pending == 0`, **a condition satisfiable before the last check run exists**: its first poll on `884f92c` saw 14, it settled on 14, and `gh api …/check-runs` for that same commit now returns **15, all `success`** — so the tag was honest by luck, not by construction. A check created after SETTLED that then failed would have been invisible to it, and *"CI 14/14 green"* is a claim two signed tag messages make. **Fixed in the waiter for this cut**: settle only when nothing is pending **and** the check-run count has been stable across two consecutive polls, and print the total so the figure is visible rather than assumed. **Still worth a row** because the waiter is a scratch script, not in the repo, so the next session rewrites it from scratch — the durable fix is either a checked-in script or a one-line rule in `contributing.md` §CI gate parity that the release checklist cites: **14 workflows, 15 check runs, and "no pending" is not "all created"** |
| after RFC 187 | patch | **One audit event's `subject` holds a resource, not a principal.** `crates/backend/src/routes/admin/legacy.rs:122`, `AdminSessionRevoked`, passes a **session id** — not the revoking admin, not the session's owner. Found by the dev team at RFC 187's G1 and confirmed at review; it is a **fourth shape** beyond the actor-equals-subject / different-principal / no-principal split the handoff was built on. **Deliberately not fixed in RFC 187**: D5 bars touching what `subject` means, and redefining a column inside the change that adds one is the wrong order — RFC 187 classifies it `(b)` so the explicit actor is recorded, which makes the event correct about *who revoked* while leaving *what `subject` means here* odd. The fix is to decide whether that event should carry the session as a resource field or the owner as the subject, and it wants its own small decision rather than riding along |
| **done 2026-11-14** | — | **A negative grep is a measurement and mine have not been treated as one.** Twice in two days I escalated a *"documented nowhere"* finding that was documented somewhere my patterns did not reach: the nine-documents claim about the assurance strategy (corrected — the behavioural citations all carried their substance inline), and the major-version authority (corrected — `contributing.md` had it, with a condition I omitted). **The project already has the rule for this and it is aimed outward**: *enumerate a matcher's vocabulary*, written after three gate matchers each missed a class. **The same discipline applies to an audit query, and more sharply**, because a gate that misses something stays silent while a negative grep becomes a stated claim in a commit message. **The practice, from here**: a `NOT FOUND` is a hypothesis until the search has been run against at least one phrasing the author did not choose — grep for the *artifact* (`1.0.0`, `strategy`) before concluding on the *concept* (*major version authority*). Both corrections are recorded in place rather than quietly edited |
| **done 2026-11-14** | — | **All five `partial` manifest rows are now verified, and the audit's last finding is the biggest authority boundary in the project.** `roles/` verified like the `rules/` files rather than left *"asserted, not verified"*. The governance model is in-repo: §2.6's evidence discipline at `rfcs/done/000-rfc-lifecycle-policy.md` **§22** (the tracked copy is the superset that carries it), the tier split and the authorization boundary in `contributing.md`. **CORRECTED 2026-11-14 — I claimed §2.5's major-version authority was "nowhere in this repository" and that is false.** `contributing.md` §Cutting a release has carried it: *"Version bumps require explicit owner confirmation; `1.0.0` requires confirmation **and** sufficient test coverage."* **My own addition to §Versioning policy even omitted the test-coverage condition**, so the claim was not merely redundant — it was less complete than what already existed. What is true and worth keeping: the *versioning policy* — where a reader works out a level — did not state it, and now cross-references it. **The cause is a negative grep.** I searched `major version.*owner` and `owner.*authoriz.*1\.0`; the real wording is `1.0.0` requires confirmation, which neither pattern reaches. **Second time in two days I built a finding on a failed negative grep** — the first was the nine-documents escalation. I have spent this session enumerating matcher vocabularies for gates I wrote for others and not for my own audit queries (next row). **One gap stays open and is the owner's**: §2.3 design-first development, because documenting the chain describes the private specs' role. Of the five rows, one closed to `extracted`, four stay `partial` with their gaps **enumerated instead of unknown** |
| ~~needs the owner's decision~~ **DONE 2026-11-14 — option 2, as the owner chose** | — | **✅ The cadence now has two tiers, and the catch-up review is written.** `docs/src/expert/attack-surface-review-cadence.md` gained the per-release tier the project's own release instruction had always described in two branches; `contributing.md` §Cutting a release makes it unskippable. **Measured before adopting**, because *per release* sounds unaffordable: across the nine intervals `0.93.0`→`0.102.0` a path trigger over the auth-relevant tree fires on **six**, touching **1–8 files** each — which is why the per-release deliverable is **one line in the CHANGELOG entry**, with findings accumulating into the quarter's review file. A full findings document two releases in three is the commitment that goes unmet, and the empty `security-review-*` series was the evidence. **The path list forces the question and does not answer it** — demonstrated: `0.99.0` touched **eight** files under `routes/admin` and every one was the `lang: &str → Locale` type change, zero auth semantics. A trigger treated as the answer would have produced a security note about a type annotation. **And the answer is recorded even when it is "no"**, because an unrecorded no is indistinguishable from never having asked — which is exactly what this found. **`security-review-2026-q4.md` is the first file in that series since v0.52.1** (next row). Original finding follows |
| **done 2026-11-14** | — | **The catch-up security review found one new defect by actually looking.** `docs/src/expert/security-review-2026-q4.md`, covering the audit-log surface across `0.97.0`–`0.102.0` instead of backfilling six per-release notes. **F-1, new**: the export's audit record is `format/rows/truncated/filter` and **omits the date range** — `0.97.0` added `since`/`until` to the export form and the audit detail was never extended, so for a windowed export the record says how many rows left and **not which rows**. For *what was disclosed?* that is weak evidence. One-line fix, natural companion to RFC 187. **Controls verified present, not assumed**: reading the audit log is audited (`AdminConsoleViewed`), exporting it is (`AuditExported`), the alarm is sticky, and a refused clean walk is stamped durably. **Six of the eight 2026 categories are out of scope for this surface and are named rather than silently skipped**, and a **ninth is proposed** — audit-trail integrity and completeness — which categories 3 and 7 do not reach. **One restraint worth recording**: my re-check of the 15-of-42 audit-kind figure produced a different number by a cruder method, and is recorded as **non-comparable rather than as a correction** — the second time today I have declined to turn a weaker query into a stated finding | Found 2026-11-14 verifying the manifest's `partial` rows rather than leaving them unverified. `rules/project-instructions-general-common.md` requires, **on release**: *"Audit for security flaws. If changes involve **new data flows, external integrations, or auth logic, update the threat model**."* **In-repo there is a relative, not an equivalent**: `docs/src/expert/attack-surface-review-cadence.md` triggers on *major* releases (1.0, 2.0), cross-cutting refactors touching auth/token-signing/session/audit, and new threat classes — **coarser, and it fires far less often** than per-release-with-auth-changes. **And its own deliverable has never been produced**: it specifies per-quarter `security-review-<year>-<quarter>.md` files alongside it, and `git ls-files` finds **none** — only the one-off `security-assurance-audit-v0.80.2.md`, and the cadence page's *"next scheduled review"* is still *"before v1.0 or 2027-Q4"*. **The case that makes it concrete**: `0.98.0` fixed a privilege escalation on the audit log — a `ReadOnly` admin could erase the tamper alarm — which is auth logic under the instruction and arguably the audit pipeline under the cadence page, and **neither review happened**. **Three honest options, the owner's**: run a review now and start the per-quarter series; bring the in-repo cadence into line with the per-release trigger and apply it going forward; or revise the instruction, if per-release was never meant literally. **Not a defect in any shipped release** — it is a process commitment nobody has been holding, and the only reason it surfaced is that the requirement lived where no reader of the repo would meet it |
| ~~after RFC 187~~ **ONE DONE 2026-11-14, two remain** | patch | **✅ Design-first development is documented** — the owner: *"Must be documented."* `contributing.md` §Design-first development carries the workflow document's §2.3 in full: the eight stages, the narrowly-scoped-emergency-fix carve-out, and **the prohibition that is the part with teeth — *important design decisions must not be made implicitly during implementation*.** Each stage is mapped to the artifact that carries it here, which doubles as the clearest statement of **what the private specifications were for** (stages 2 and 3, at the `0.78.13` baseline) without publishing them. Two worked failures are recorded beside the rule, both from this project: RFC 132's rendering policy *silently abandoned one screen at a time* while RFC 115 migrated to a client framework, and `0.102.0`'s **"Actor"** column asserting agency the data could not support. Both are the same shape — a design decision taken by default during implementation, with no record anyone could later disagree with — and a stage order without the prohibition would have caught neither. **Still only outside the repo, and still judgement calls**: *"less is more"* as a stated UI/UX principle (close enough to the owner's own philosophy that it belongs on a design-principles page), and the documentation personas, which the book's `beginner`/`expert` split already half-implements without saying so. Original text follows. **Three project-instruction items still only outside the repo, each a judgement call rather than a copy.** Enumerated 2026-11-14 (the manifest row is now specific instead of *"not verified"*). (1) **The design-before-implementation workflow chain** — *Requirement Definition (Planning, RFC) → External Design → Internal Design → Program Design → Implementation → Testing* — which is also **why the external-design and requirements specs exist**, so documenting it explains the private documents' role; the owner may prefer that stay private, which is why it is a row and not a copy. (2) **"Less is more"** as a stated UI/UX principle — *"Sophisticated UI/UX comes from both of limited information and considered user workflows… excessive data at a glance brings serious noise to immature users"* — which is close enough to the owner's fundamental philosophy that it belongs in a design-principles page, not buried in a rules file. (3) **The documentation personas** (New / Intermediate / Maintainer paths), which the book's `beginner` / `expert` split already half-implements without saying so |
| **done 2026-11-14** | — | **Two unwritten conventions written down, one of which had cost four releases.** Verifying the manifest's `partial` rows found the **test-file organization rule** — `src/some_mod.rs` + `src/some_mod/tests.rs`, never `#[test]` inside the implementation file, split into `tests/` submodules when large — **enforced by practice across v0.75.0–v0.78.0** (four releases spent entirely on test-file modularization: `templates/tests.rs` 2,057 lines into 7 submodules, `introspect/tests.rs` 1,519 into 6, then six more splits until every host-buildable test file was under 500 ELOC) and **documented nowhere.** Every `tests.rs` in the tree follows a rule a new contributor could only learn by having a review rejected. Now in `contributing.md` §Test file organization, with the Rust 2024 / 2018+ module layout and the English-only rule alongside it. `project-instructions-rust.md` moves `partial` → **`extracted`** |
| ~~needs the owner's decision~~ **DECIDED 2026-11-14, delegated — and this row's own claim is corrected below** | — | **I overstated this, and the correction matters more than the decision.** This row said a tracked file *"defers to them as governing"* and that the gap was *"larger than the assurance strategy"*. **Both are wrong.** `contributing.md:374`'s word "governing" sits inside a **CHANGELOG/tag reconciliation exemption list** explaining why `0.78.13` is documented but never tagged — a historical note, not a behavioural deferral. And **every behavioural citation of those specs already carries its own substance inline**: `pages/sessions.rs:7-12` cites External Design §S-11 *and enumerates all three UX requirements*; `scope_breadcrumb.rs:3-4` cites mockup §8.2 *and states the rule*; `rfcs/done/017:210` cites Requirements §5 *and gives the uniqueness check in full*; `rfcs/done/132:27` **quotes** External Design v2 §4 verbatim before replacing it, with the successor policy in the book. **So the practice already satisfies the owner's rule** — cite provenance, carry the substance. What genuinely failed was **definitional metadata with no inline substance** (Tier/Category on 64 headers), which is fixed. Original claim retained above for the record. **The inverse audit was still worth running** — it is how the practice was established as sound rather than assumed |
| **DECIDED 2026-11-14 (delegated)** | — | **Direction: do not publish the specs. Declare the repository authoritative for current behaviour; the specs are inputs of record at their baseline.** Reviewed against the owner's philosophy. **Publishing fails it on two counts.** The specs' declared baseline is **`0.78.13` against today's `0.102.0` — 24 minor versions stale** — and `contributing.md` already records that *"the tree those documents describe cannot be checked out"*. Publishing them would put a second source of truth in front of readers, **and the stale one would look authoritative**: that is a confusion generator, against *"for users not to be confused or misunderstand"*, and two divergent specs is not *"finally clean"*. **Extraction is already the practice and it already works** — ADR-020, RFC 132, and the three citation sites above all cite provenance and carry substance — so the decision is to **name the practice and check it, not invent one**. The **79-page book** is the current product documentation; the specs are the 0.78.13 inputs that produced it. Recorded in `contributing.md` §Documentation self-containment. **Reversible**: it is a documentation position, and publishing later remains open if the specs are ever brought current | The citation audit could not have found this — it looks for what tracked files cite, and `cesauth-requirements-v2-v0.78.13.md` has **0** tracked citations. Found by inventorying `.git-exclude/` instead. **`docs/src/expert/contributing.md:374` names them** *"the declared baseline of the governing requirements and external-design specs"*, and `scripts/drift-scan.sh:755` carries a release-reconciliation exemption keyed to their version (`0.78.13`). So the repo **defers to them as governing** and no reader can open either. **This is larger than the assurance strategy that started the audit.** Also found: `rfcs/handoffs/132-view-rendering-policy/implementation-handoff.md:82` instructs *"Amend External Design v2 §4 line 273"* — a tracked handoff whose task is an edit to an untracked document. **Two honest resolutions, and the choice is the owner's**: publish them (or a public subset), or extract the governing statements the repo relies on into tracked documents the way ADR-020 did for the strategy. **Not a judgement that privacy is wrong** — a requirements spec is a plausible thing to hold privately; the problem is a tracked file calling it governing |
| **after the next cut** | patch | **Two more untracked documents whose in-repo mirroring is unverified**: `.git-exclude/rules/project-instructions-general-common.md` and `project-instructions-rust.md`. I sampled one heading (`## Feature Development`) and did **not** establish whether their content is mirrored in `docs/src/expert/code-style.md` / `contributing.md` — so this row is *unverified*, not *broken*, and says so. **And one piece of good news from the same audit, recorded because I nearly reported it as a risk**: `.git-exclude/rules/000-rfc-lifecycle-policy.md` (617 lines) and the tracked `rfcs/done/000-rfc-lifecycle-policy.md` (700 lines) differ — **and the tracked copy is the superset**, carrying §22's evidence-term amendment (RFC 151) and a project adoption note the private copy lacks. So for RFC 000 the authority is already in the repository and the private copy is the ancestor. Diffing before claiming a divergence is what kept that from being a false finding |
| **proposed, mine to build on the owner's word** | patch | **Prevention: a tracked manifest of the untracked documents, each classified `provenance` or `authority-extracted`, with the stale-entry discipline.** The gate shipped 2026-11-14 catches a tracked file *citing* a normative private directory by path. It cannot catch the two shapes that actually bit: a private document that **nothing cites** but the repo depends on (requirements, external design), and a tracked file that **defers** to one as governing in prose. A manifest closes both: every file under `specs/`, `roles/` and `rules/` gets a row saying which it is, and if `authority`, where in-repo its governing content lives. Gate it the way `I18N_CEILINGS` and `E6_BEARER_LEGACY_EXEMPT` are gated — **a file present on disk with no manifest row fails, and a row naming a file that is gone fails** — so a new private document cannot quietly become an authority. **Why a manifest and not a reminder**: this is the fifth instance of one pattern (ADR-013's deferral cited as settled law by nine documents; `operator_shell.rs` citing RFC 034 for a locale policy that RFC does not contain; the crates.io policy I wrote an RFC against without reading; `strategy §N`; now the requirements spec), and the project's own rule is that **a rule that keeps failing needs a new default, not new wording** |
| ~~needs the owner's decision~~ **FIXED 2026-11-14** | — | **✅ The owner: *"Must be fixed… Audit it carefully."* Audited, and it was larger than the nine documents I first reported.** Measured: **94 tracked files, 161 citations** of `.git-exclude/` paths — but **154 are the evidence class** (83 `review-request/`, 71 `reviewed/`), whose conclusions *are* carried in-repo (6 ROADMAP rows state a verdict inline, 14 state host-test figures). **The normative class was smaller and far worse**: `Tier · Category` is a header field on **64 RFCs** and a column in `rfcs/README.md`, and **neither label was defined anywhere in this repository** — Category A–D came from the untracked strategy's §6, and **`P0`–`P3` was defined nowhere at all, in the repo or out of it.** Fixed: **ADR-020** carries the Category taxonomy, the §12 standing direction, the §9 design guidance, and the two §5 invariants that RFCs 118 and 120 cite *as authority*; the Tier scheme is recorded there too, **labelled as derived from usage rather than recovered**, since no source defines it. `rfcs/README.md` defines both at the point of use. **The sharpest thing the audit found**: `rfcs/done/118:83` cited `strategy §5.2` for *"typestate as optional"* — the source lists typestate among its important invariants and marks the **TLA+ model** optional. A citation that misread a document **no reader of this repository could check**, standing for two releases. RFC 118's decision is unaffected; the citation is corrected in place and in ADR-020 §5. Rule in `contributing.md` §Documentation self-containment — **normative content in, evidence pointers out** — and **gated** (next row) |
| **done 2026-11-14** | — | **The self-containment rule is gated, both halves driven.** `drift-scan.sh` gained a tenth section: (1) ADR-020 must exist and still contain the **8 definition tokens** 64 RFC headers resolve against — gutting one gives exit 1 naming it; (2) **no tracked file may cite the two normative `.git-exclude` directories (`specs`, `roles`) by path** — planting one gives exit 1, and **0 do today**, so it lands green as a regression guard. Evidence pointers to `review-request/` and `reviewed/` are deliberately **not** forbidden, because their conclusions are summarised in-repo and that summary is what makes them acceptable. **Two self-inflicted faults caught while building it, both this project's own named failure modes**: the pattern matched the rule's own statement of what it forbids — the third `inner_html`/`lang=` self-referential match, handled by exempting the rule's home rather than weakening the pattern — and **my first token list asserted four strings ADR-020 does not contain** (it writes the labels as table cells), which is *check it exists before naming it*, broken inside the gate meant to enforce documentation integrity. Both fixed by measuring the document |
| ~~needs scheduling, mine~~ **RESOLVED 2026-11-14** | — | **✅ RFC 124 is narrowed to TLA+ only, and the cut fell on its own dependency seam rather than on my preference.** Its `Depends on` line bundled two tools' prerequisites: the **TLA+** half needs **RFC 118** (`FamilyModel`) — **shipped** — while the **Kani** half needs **RFC 120** (`scope_covers` is RFC 120 invariant 6) — **not shipped**. So *the blocker that held the whole RFC belonged to only one half of it.* RFC 124 is now TLA+ on the refresh-token family lifecycle, one tool, one target, **unblocked**, box halved; **Kani leaves it** and is owned by the trial row at RFC 183's two TOTP obligations, which need neither 118 nor 120. The old Kani target list is **preserved as a future candidate set**, still RFC 120-dependent and explicitly **after the trial reports** — running Kani on four authorization functions before knowing whether Kani is adopted at all is the *"too wide range"* the owner warned against. **And one of those targets should be dropped when revisited**: `constant_time_eq_bytes` is listed with RFC 124's own admission that *"timing is out of scope for Kani"*, and timing is its entire purpose — the same mistake ADR-019 §5 credits RFC 183 for avoiding when it declined that exact function as a Verus target. Driven by **ADR-019 §5's one-target rule** and the owner's 2026-11-10 cost instruction, both of which a two-tool 10-day pilot violates | Surfaced by ADR-019 §7. RFC 124 is still `Proposed`, names **Kani + TLA+**, explicitly excludes Verus, and is **blocked on RFC 120 — which has not shipped** (`rfcs/done|accepted` has 118, not 120). The queued Kani-trial row does RFC 124's **Kani half** at a deliberately smaller scope fixed by the owner's cost instruction, with **no dependency on RFC 120**. So the same work has two homes with different scopes and different blockers, and the trial row would satisfy part of an RFC that is formally blocked. **ADR-019 deliberately did not resolve this** — reconciling two plans is a scheduling decision, not something a consolidating ADR may do silently. Options: narrow RFC 124 to TLA+ alone and let the trial row own Kani; or supersede the trial row into RFC 124 and unblock it from RFC 120; or withdraw RFC 124 and let ADR-019 plus the row carry the whole position. **I own this call**; it waits only because the Kani trial is not the next cut |
| after RFC 187 | patch | **Gate the crates.io publish invariant, so the schedule is forced by the tree rather than by recall.** One `drift-scan.sh` section asserting: **`publish = false` on all seven crates ⟺ the *"public surface … may change between minor versions"* sentence stands** at `README.md:158` and `CHANGELOG.md:10`. Fail on either side moving alone, with the message naming which direction and what it implies — sentence gone while unpublished means an API-stability promise the project declines to ship, and `publish = true` while the sentence stands means shipping a library it says may break every minor. **Cheap**: two greps and a count, in the file that already holds nine such checks. **The point is that it needs no calendar** — it fires exactly when the gating criterion's own condition changes, which is the only kind of trigger this project has found to survive, after watching two dateless deferrals harden into policy. Sequence it after RFC 187 because that RFC changes the export format, and a format change is the sort of thing that would move the stability sentence |
| **done 2026-11-12** | — | **An evidence log must contain the values the report asserts from it** — added to `rfcs/handoffs/TEMPLATE.md` §10 after the **third** round lost to an under-specified evidence requirement of mine. Screen 2's locale log proved real HTTP, a live per-request CSP nonce, the full header set and a redacted token, and proved **neither** of the two values its table was about, because curl was never asked to write the body. I had specified the request side and the redaction. **Name the values, not just the file.** The two prior instances were the cross-reference to a test command (which invited `cargo test --workspace`) and the line-count assertion that was a snapshot rather than a quota |
| **noted 2026-11-12** | — | **The i18n ceiling's stale-entry rule caught its first real stale entry in ordinary use.** `admin/audit_chain.rs` carried a ceiling of **27** from the 0.101.0 rebaseline — which scored the dead template's *own* English — and screen 2's deletion of that file made the entry stale on the next run. The dev team removed it rather than zeroing it, which is right: a file that does not exist gets no entry. **Until now the rule had only ever fired in the synthetic drive I ran at review to prove it could.** It was argued for on the grounds that a baseline accumulates slack nobody notices; it has now done that job unprompted, which is the only kind of evidence a gate's design ever really gets |
| after 0.102.0 | patch | **The CSR operator screens have no shared chrome, and the component that would give it to them is dormant** — raised by the dev team at screen 2's review as *"are two i18n slices in a row quietly expanding what parity excludes?"*. **Answered: no, and it is a row they already have.** Verified: **no page under `pages/` mounts `OperatorShell`** — it exists, was imported at RFC 180, carries its own catalog calls, and has zero mount sites. So the sidebar, role badge and tab nav that `admin_frame()` gave the server templates are absent from **every** CSR operator screen and have been since slice 1 at **0.95.0**, three releases before either i18n slice. An i18n slice is the wrong place to notice it and the wrong place to fix it; leaving it alone twice is correct, and **deciding it silently would not have been.** This row is the restoration, and it belongs with the dormant-components row above |
| **after 0.102.0** | patch | **The i18n gate's totals double-count, and `0.101.0`'s tag says the wrong thing about why nine badges were missed.** Found 2026-11-12 answering screen 2's G1, where the dev team's count (31 new keys + 4 reuses = **35** call sites) disagreed with my `~50` estimate taken from the ceiling of **55**. Re-derived: clause (a) alone matches **41** literals on `pages/operator/audit_chain.rs`, clause (b) matches **14**, and **every one of the 14 is a literal clause (a) already counted** — so the file holds **41** distinct literals, and their key list accounts for exactly those 41 (35 call sites + 6 extra occurrences from five shared keys). **Their count was right; my estimate's basis was wrong.** Mechanism: each badge is its own short raw string ending just after `</span>`, so `"[^"]*CJK[^"]*"` spans from the quote closing `class="badge"` to the raw string's terminator and matches, **markup included** — `">検証未実行</span>"`. Verified: clause (a) reaches **all nine** badges. **So `0.101.0`'s claim that they were "invisible" is false**; the genuinely invisible case is the **three frames' skip links**, where clause (a) really does score 0 because those raw strings continue past the text with more quoted attributes so no fragment ever closes. Two cases conflated, the wrong one signed. **The substantive claim survives** — the badges were unconverted for four releases — and *counted as a markup fragment* is a poor kind of seen. **The gate is unaffected as a gate**: monotonic, ceilings keep their force, conversion still drives a file to 0. This row is for de-duplicating the count so the number reconciles to a file's contents, because a figure nobody can reproduce invites the next reader to distrust the gate |
| after 0.102.0 | patch | **The catalog renders one English word as two Japanese words.** `Status` is `ステータス` while `TenantInviteColStatus` and `TenantDeletionColStatus` are `状態` — all three `En => "Status"`. Found 2026-11-12 checking whether screen 2 could reuse `Status` without silently changing rendered Japanese (it can; the bare key matches that screen's word exactly). Pre-existing and small, but it is a register split inside the catalog itself, which is the thing the catalog exists to prevent. Pair it with the back-link register row above — both are *pick the construction and bring the outliers into line*, and neither is any one screen's |
| after 0.102.0 | patch | **One operator journey, three names for the same screen.** Surfaced by the dev team at screen 2's G1 and sharpened at review: they click screen 1's link labelled **"Chain verification status"** (`AuditViewerChainLink`), land on a page whose `<title>` is **"Audit chain"** and whose `<h1>` is **"Audit chain verification"**. Three names in one click. Converted as-is in 0.102.0 because D1 bars redesign mid-conversion; this row is the reconciliation. Bears on *"users not to be confused or misunderstand"* |
| ~~0.102.0~~ **shipped 2026-11-12** | **minor** | **✅ SHIPPED — tag `0.102.0` on `5fa0ce0`, authorized by the owner, signed and `verified: true` on both the commit and the tag object. CI green at both levels on the first attempt: 14/14 release workflows and 15/15 check runs.** **✅ ROUND 2 ACCEPTED, no further rounds.** The re-run log carries all three asserted pairs (6 `lang=`/`<title>` matches, 3 Bearer lines all redacted, 6 live CSP nonces, the header-absent case verified from its own request lines). **Their diagnosis corrected mine**: I said curl was never asked to write the body; in fact `curl -o <file>` sent it to a separate unsaved file — a more useful failure to have named, because a reader of that command would see the `-o` and assume the body was kept. Their sentence to keep: *"verified directly from the log this time, not asserted from a table built while writing the report."* **Bundle reported both ways, per 0.101.0's own finding**: code delta **+1,415 B** at the version pinned, absolute **901,768 B** after the bump (`+1,864`), so **449 B of the naive figure is the version string** and `shim.js` moved a byte for the same reason — the naive number would have charged 1,864 B to 31 catalog strings when 1,415 is theirs. **✅ T1–T7 ACCEPTED, `378c29f`.** Review: `.git-exclude/reviewed/185-slice3-screen2-review.md`. 31 new keys, both `inner_html` sinks gone, the route negotiates, the 281-line template deleted, host **1,706/0/4** across 12 lines with the arithmetic reconciling exactly (`+1 − 6 = −5`), route-contracts every figure identical, drift-scan 103/66/69 clean, bundle **+1,415 B** verified to the byte. **They measured the bundle with the version string held constant without being told to** — which is exactly the control the 0.101.0 finding called for, so +1,415 B is a clean *code* delta for 31 keys in two locales. **One round-2 item**: the G3 log captured real HTTP, a live CSP nonce and the full header set but ended each request at curl's `{ [1665 bytes data]` — so the `<html lang>` and `<title>` values its own table asserts are **not in it**, a regression from the body-containing log they themselves produced one screen ago. **My G3 wording is why it was possible**: it required the request headers and the redaction and never said to capture the body. Worth a re-run rather than a downgrade, because the tag will state that negotiation works and two tag messages have already needed corrections. **Both their review questions answered yes**, and the second better than yes (next rows). **RFC 185 §5.3 screen 2 — the chain-status screen**, `rfcs/handoffs/185-multilanguage-is-required/slice3-screen2-chain-status-handoff.md`. **The screen the gate was widened for**: nine of its Japanese strings are raw-string HTML badges invisible to every gate before 0.101.0, rendering unconverted since 0.97.0 through two of my reviews. **Two things make it unlike screen 1**: there are **zero** existing `AuditChain*` keys (screen 1 reused 18 of 24), so ~50 new keys need **new English copy on a security surface** — the words that tell an operator their audit log may have been rewritten — which makes G1 the heavy gate here; and the badges are built as HTML strings reaching the DOM through **two `inner_html` sinks** (`:219`, `:258`). **They are restructured into Leptos views, not wrapped**: wrapping `lookup()` inside the raw strings is the smaller change and the wrong one, because it keeps both sinks on the audit-tamper screen. **No exploitable path exists today** — the only interpolation is `{seq}`, an `i64` — which is the reason to remove them calmly now rather than urgently, and the report is forbidden from calling it a vulnerability fix. Also carries the dead 281-line `admin/audit_chain.rs` deletion under the standing clearance rule, and decision 1's label fix. **Explicitly out**: RFC 187's actor column, the `actor` query parameter, and the ~725 server-template literals. **G1 RETURNED 2026-11-12, APPROVED with one wording change** (`AuditChainStatusNoRuns` En → "Not yet verified"), `.git-exclude/reviewed/185-slice3-screen2-g1-decision.md` — 31 new keys, not ~50 (3 reused the screen-1 `Fetch*` family exactly, 1 reused the existing screen-neutral `Status` key, and five keys serve an `aria-label`/`<h2>` pair each). **✅ RETURNED 2026-11-12** — T1–T7 complete. `status_badge`/`consistency_badge` now return `(class, text)`; both `inner_html` sinks gone, no exploitable path existed either way. `AuditViewerActorLabel`/`AuditViewerColActor` carry decision 1's "Subject" values. G2 held region-by-region against `render_summary`/`render_checkpoint`/`render_verify_form` — no arm unreachable; the 3-arm-to-4-arm consistency split is a widening already live before this cut, not a gap. `admin/audit_chain.rs` (281 lines, 6 tests) deleted; its own stale ceiling entry (27, from the 0.101.0 rebaseline) removed too — `drift-scan.sh`'s own check caught it, since T6 only named the converted screen's entry. G3 landed live (`wrangler dev`, three `curl -v`, token redacted): `en`/`ja`/absent all 200, `<html lang>` and `<title>` both negotiate correctly. Gates: host **1,706/0/4** (+1 for the converted screen's own tests, −6 for the deleted template, reconciles exactly); route-contracts and warnings unchanged; drift-scan ceiling **0** for the converted file, 103 scanned/66 hit/69 entries/0 violations/0 stale; bundle **901,319 B** (+1,415 B, the 31 new catalog strings in both locales). Full report: `.git-exclude/review-request/185-slice3-screen2-report.md` |
| **ACCEPTED 2026-11-17, queued for 0.108.0** | — | **RFC 188 — the chain vouches for the payload; the console shows the columns.** **✅ ACCEPTED by the owner 2026-11-17**, `rfcs/accepted/188-the-chain-vouches-for-the-payload-the-console-shows-the-columns.md`, written the same day as the architect's parallel work during 0.107's dispatch. **Not dispatched**: 0.107.0 is in flight and this project does not dispatch the next release while a cut is pending, so Phase 1's slice boundaries get drawn at 0.108.0's scoping. The acceptance carried no separate answers to the RFC's three open questions, so **each is resolved to the recommendation it already stated** — Phase 1 alone first, count before marking, acknowledgement required — written out as decisions in §6 so a disagreement has a position to land against, and all three still reversible because nothing is built. Closes **F-7** (Medium), open since 2026-11-13 and rowed for four cuts. `verify_chain` checks three things per row and **none of them reads an indexed column**, so an in-place `UPDATE` of `actor`/`subject`/`reason` leaves verification reporting `valid: true` while changing what the audit viewer, the admin search **and the exported CSV an operator archives as evidence** all display — beside a screen that says *"✓ Chain valid"*. **The argument for closing it now is that it is nearly free**: `Event` carries a twin of all seven columns and declares no `skip_serializing_if`, the writer populates the columns from those same fields with no truncation or normalisation, the D1 adapter binds one-to-one, and `AuditEventRow` already holds both halves — so the comparison costs one JSON parse per row inside a walk already paged at 200, with **no migration, no new hash input, no re-chaining** (re-chaining being the one operation a tamper-evidence design must never need). Nine decisions, including: a divergence **accumulates rather than breaking the walk** (the chain is intact and stopping would mask a later real break); the `#[serde(default)]` on the new result fields takes RFC 184's precedent with the **opposite** default and the same reason, so the console must distinguish *not looked at* from *looked and clean*; the verifier's payload mirror lives in core with a **cross-crate pin test in backend**, because two shapes that must agree and cannot see each other is drift this project has already shipped once; and `created_at` is declared **uncovered**, having no payload twin by design. Three open questions carry recommendations (phases apart, count before marking, acknowledgement required). Accepting it is accepting the shape, not scheduling it. |
| **0.110.0 — SHIPPED 2026-11-27** | **minor** | **✅ RELEASED 2026-11-27, owner-authorized** — `0.110.0`, signed tag, CHANGELOG entry with its security answer; gates and bundle in the entry. `.git-exclude/reviewed/0.110.0-round2-accepted.md`. Bundle CI-to-CI **+834 B** at the pinned version, 35% of budget; **15 workflow runs, 16 check runs, all green** — and the check-run count is a rule now, not a number (16 + `Security audit` only when `cargo audit` reports). **🔁 ROUND 2 REQUIRED 2026-11-25 (slices A+B)** — every figure reproduces; six small items and one key I withdraw, `.git-exclude/reviewed/0.110.0-slices-a-and-b-round1-review.md`. **Three slices: the tenancy console starts being finished, two findings get readers, and two advisories get dispositions.** **Slice A — one status vocabulary, and a list that says what it knows**: `rfcs/handoffs/0.110.0-tenancy-console-slice-1/one-status-vocabulary-and-a-list-that-says-what-it-knows-handoff.md`. Three live defects on one screen: the tenant list renders `format!("{:?}", t.status)` so operators read Rust variant names in both locales (the i18n ceiling **cannot see it** — a formatter is not a literal, which is how four i18n slices walked past it); the `Created` and `Id` columns are missing although `Tenant` already carries both and `page_json` serialises the whole struct, so **no backend change is needed for them**; and — found while scoping — **`repo.list_active().await.unwrap_or_default()` means a D1 outage renders *"No tenants are registered yet."***, a confident factual claim about the deployment produced by an error. That is D5's rule broken on a **live** screen, and worse than a plausible number because the sentence asserts a fact; the fix is the three-state pattern `0.108.0` already built (*none* / *unreadable* / *here they are*). **Plus one disclosed surface change**: `TenantRepository::list_active()` is `WHERE status != 'deleted'` — it returns every non-deleted tenant including Pending and Suspended, so the name says the opposite of what it does, on the exact method this slice makes statuses visible through; renamed `list_non_deleted` across the trait, both adapters and three callers (one of them `api_v1/tenants.rs`), leaving the four correctly-named `list_active`s on other traits alone — checked, not assumed (`plans` really is `WHERE active = 1`). **Slice B — the signals get readers**: `rfcs/handoffs/0.110.0-signals-get-readers/f5-f6-f9-handoff.md`, transcribing the settled design. F-6's `clean_walk_refused_at` reaches no reader at all; F-5's truncation notice lives in a header a browser download discards, so the cap is stated **before** the click and the marker goes in the filename, never in the file — *corrupting the evidence format to carry a warning about the evidence is the wrong trade*; F-9's filename carries one of six query dimensions, so two evidence exports collide, and now carries the moment too. **One decision this dispatch adds**: the filename carries the moment and the marker **only** — encoding subject/actor/range would make it filesystem-hostile, the rows are in the file and the filter is already in the export's own audit row, and two exports a second apart still collide, which the report must say rather than pretend otherwise. **Slice C — the two advisories get dispositions**: `rfcs/handoffs/0.110.0-advisory-dispositions/url-bump-and-chrono-ignore-handoff.md`. `url` takes the **patch bump** (2.5.9, exactly two crates move) and **the reachability investigation my own row asked for is dropped, not deferred** — the right gate for an expensive fix is disproportionate for a cheap one; `chrono` gets a dated ignore **with a retirement condition** in `.cargo/audit.toml`, which — contrary to `audit.yml`'s own header comment — **already exists with three such ignores**, so that stale comment is fixed in the same commit. **Scheduling note recorded now rather than discovered**: `CHANGELOG.md` is at **84%** of budget with ~12.8 KB headroom; this cut's entry fits, and the one after it does **not** — the split is forced before `0.111.0`'s entry. **✅ SLICE C CLOSED + BOTH G1s RULED 2026-11-25**: `.git-exclude/reviewed/0.110.0-slice-c-review-and-two-g1-decisions.md`. Slice C verified independently (two crates moved, `.origin()` uncalled, the ignore carries a retirement condition, **`audit.yml` run 45617463152 green**) and went beyond the handoff by running both advisory tools. G1-A approved with one copy change — the fetch-failure message drops its *"this does not mean there are no tenants"* clause, because a UI that pre-empts its own misreading reads as unsure and the separate message already carries the distinction. G1-B approved as submitted; `resolve_max_rows` shared by both routes satisfies the no-restated-constant rule **structurally**. One doc item for T4: `export_max_rows` is already on the wire and **not** in `route-contracts.md` — F-4's defect class, in the same file, during the cut that re-derived it. | |
| **0.109.0 — SHIPPED 2026-11-25** | **minor** | **✅ RELEASED 2026-11-25, owner-authorized on both the tag and the publish** — `0.109.0`, signed tag, CHANGELOG entry carrying the security answer (**no new security-relevant surface**; what changed is *which copy of a value the readers trust*), the named residual (`AuditSearch` still filters the indexed column, so a tampered column can hide a row — pinned by a test), and the one advisory left open behind its reachability check. Gates captured green in `.git-exclude/release/0.109.0/`. **The Release published itself** from the tag push, by the workflow this cut added. The dev team also fixed the evidence cleanup unprompted (`2eb7586` untracked both directories, `ac12d5b` put the full-path rule in the handoff template with the incident recorded). **Slice A — RFC 188 Phase 2, the readers read the evidence**: `rfcs/handoffs/188-audit-column-divergence/phase2-the-readers-read-the-evidence-handoff.md`. Closes the half of F-7's residual that `0.108.0`'s own entry named: the audit viewer, the admin search and the CSV/JSON export still display the **indexed columns** — the values an in-place `UPDATE` changes — while the chain screen reports separately that they diverge. **Measured before dispatch, and it is one mapper**: `search` already returns `AuditEventRow` with `payload` (no query change, no extra D1 bytes), exactly one site maps a row to what readers see (`adapter-cloudflare/src/admin/audit_query.rs:93`), and **all three surfaces consume `AdminAuditEntry`** — the viewer's JSON serialises it, the CSR view deserialises a subset with `serde(default)`, and the export builds both formats from it. **Seven decisions**, the load-bearing ones being: an unparseable payload **does not fall back to the column** (a silent fallback restores the exact gap Phase 1 closed); a diverged row is **marked** in the viewer and the export, which RFC 188 §6 resolved to *"mark only if Phase 2 lands"* and is now nearly free because the mapper is already comparing; the flag counts **all seven** columns, so a row is marked even when the diverging field is not on screen; **the filters keep using the columns** — that residual is traded, not removed, and test (7) pins it so nobody later believes otherwise; the export gains **one appended column** per RFC 187 D4's precedent, a disclosed surface-contract change; and **the test double must agree with the real adapter**, which has its own mapper and has shipped a dead match arm under a green suite before. G1 gates the mark's copy, whose hard sentence is that a marked row's *displayed* values are the sealed ones while the column it was *filtered* on may differ. **Slice B — a GitHub Release built from the CHANGELOG, and the 12 KB nobody has named**: `rfcs/handoffs/0.109.0-release-machinery/github-release-and-bundle-attribution-handoff.md`. **The owner asked for CI to publish release notes**; the request is the acceptance, so there is no RFC and the decisions live in the handoff. **The notes come from the CHANGELOG entry and nowhere else**: GitHub's `--generate-notes` would add a *fourth* account of what shipped, derived from commit subjects, with no security answer and no gate figures — this programme has spent six cuts removing records that disagree with each other. Fail the workflow if the entry is missing or empty rather than publishing generated notes. **The interaction nobody would have expected**: `release-gate-manifest-check.sh` queries `actions/runs?head_sha=$SHA` **with no event filter**, and a tag push carries the same head SHA as the release commit — so a tag-triggered workflow would be reported `UNEXPECTED` and **fail the manifest check today**. Filing it under `not_on_release_path` would be false (it *does* run on a release), so the manifest gets a **third list** and the script must account for it **whether or not the run has registered**, because the branch push and the tag push race. Also: `contents: write` makes this the **first workflow in the repo that writes to the repository** — job-scoped, two named triggers, no `pull_request`, no new secret; the Release is **derived** and the signed tag stays the authority; no artifacts attached, because the Worker is deployed rather than distributed and attaching the wasm would imply a channel nobody has agreed to support; and the check-run doctrine moves a third time, to **17** on a release tip. Proof without an outward-facing surprise: dispatch it against the already-tagged `0.108.0` as a **draft**, diff the body against the extractor, then publish — `0.108.0` deserves a Release — with `gh release delete 0.108.0` named as the one-line reversal. **T5 answers the bundle question** `0.108.0` left open (+12,841 B, 8.5× the per-key cost) with `twiggy` symbol sizing in CI: name the symbols, change nothing about what is linked, and if the stripped artifact has no usable names say so and measure the pre-`wasm-opt` one. **✅ SLICE B REVIEWED + PHASE 2 G1 RULED 2026-11-25**: `.git-exclude/reviewed/0.109.0-slice-b-review-and-phase2-g1-decision.md`. **Slice B accepted with one required round 2.** Verified myself: the **Release is real and correct** (published 2026-11-25T07:54:54Z by `github-actions[bot]`, not draft, not prerelease, **0 assets**, bare-version title, and its body **byte-identical to the extractor's 10,340 B** plus the D4 provenance line); the extractor's exits (3 / 0 / 0, and `0.93.0`'s EOF case); the workflow's two triggers, **job-scoped `contents: write`**, the only `pull_request` being a comment explaining its absence, and no `--clobber`/`--draft`/`--prerelease`/`--generate-notes`; the manifest's third list with a reason citing D7 **and** D8; and **D8's both-directions proven by two real commits** — `c76eafc` reports 14 triggered (the workflow did not exist then: absent, accounted for), `fc38eb2` reports 15 (present, accounted for), which is better evidence than the scratch test I asked for. **17 check runs confirmed from the API**, `publish` among them, so the doctrine correction is measured rather than predicted. `twiggy` pinned at 0.8.0 **with a finding attached** (0.7.0 panics on this project's wasm) — how a pin should be recorded. **Round 2, and it is the one claim I could not reproduce**: the report cites **seven** files under `0.109.0b-evidence/` and **none exists** — no such directory. Most claims stand anyway because I reproduced them live, but the bundle attribution was the one whose purpose was *"named symbols, not a theory"*. I fetched **CI's own** `twiggy-top-40` artifact (run 45573617639, which does exist) and it **contradicts two sentences**: the report is `-n 40`, **40 rows**, with **exactly one** mentioning `ChainStatusView`/`ColumnDivergence`, so *"9,155 bytes across 51 rows"* cannot come from it; and that 4,301 B row is a **`serde_json` deserializer** symbol, not *"the largest named `cesauth_frontend` symbol after `i18n::lookup`"* — `i18n::lookup` (9,849 B) is `cesauth_core`, with `flt2dec` and `dlmalloc::malloc` above 4,301. **71% is not established** (4,301 B is 33% of the delta); not disproved either, so round 2 either produces the measurement that supports it, with the prose matching what the rows say, or retracts the figure. **What the artifact does support and is worth keeping**: the measurement build is **90.54% "function names" subsection**, and the largest real symbol in the bundle is `cesauth_core::i18n::lookup` at **9,849 B** — the catalog's own match arms, growing with every key, which is a better-supported lead on per-key cost than the serde story. **RUSTSEC-2026-0592**: right not to fix inside a release-machinery slice, **wrong to leave unrowed** — rowed below with the reachability work the report skipped. **Phase 2 G1 approved with three changes**, T4 unblocked: **(1) carry the unparseable state, do not infer it** — `payload_and_divergence`'s `Err` arm *knows*, and flattens to `(default_mirror, true)`, identical to a row diverging on `ip` whose four display fields are legitimately empty, so the proposed *"absent field on a marked row"* inference is wrong in a describable case; one field, **three states** (`clean | diverges | payload_unreadable`), **free now and a second disclosed surface change later** since T3's export column has landed in this same uncut release — and a boolean that means two different things is an API that confuses; **(2)** the three-sentence `aria-label` is read in full **per marked row** by a screen reader while the note already carries the explanation, so the label becomes one short phrase; **(3)** `(unreadable)` in the subject's cell reads as *the subject* being unreadable — name the artefact: `(payload unreadable)`. Accepted as argued: the export header stays `diverges_from_payload`, unlocalized, one name across surfaces; a header rather than a bare glyph; *"diverges"*, never *"tampered"*. Collision-free against the **325**-arm catalog; gates host **1,777 / 0 / 4 across 12 lines**, drift clean. **✅ BOTH SLICES CLOSED 2026-11-25**: `.git-exclude/reviewed/0.109.0-final-review.md`. **Slice B round 2 accepted, and they found the real error, which was not the one I named**: the 9,155 B figure was *right*; the sentence around it described a wider grep (`ChainStatusView` **or** `ColumnDivergence`) than the one that produced it (`ChainStatusView` alone). I re-summed their committed evidence myself — **51 rows / 9,155 B / 71.3%**, **20 / 3,460 / 26.9%**, **71 / 12,615 / 98.2%**, zero rows containing both substrings, largest row 4,301 B — every figure reconciles, and taking their own sentence literally the answer is **98.2%, larger than claimed, not smaller**. They reported both scopes rather than swapping in whichever flattered the conclusion, and **raised the caveat I had not**: the percentages live inside an unstripped non-`wasm-opt` measurement build while the delta is measured in the shipped gzipped artifact, so it describes *where the growth concentrates*, not a byte-exact reconciliation. **Phase 2 closed**: all three G1 changes landed (`PayloadDivergence{Clean,Diverges,PayloadUnreadable}` with `snake_case` serde and a doc comment saying why the two facts must not collapse; the short label; the artefact-naming marker), and **G2 proves the slice's point on the wire**: the seeded row whose `subject` **column** said `TAMPERED-bob-column` while its payload said `bob` returns `"subject":"bob"` with `"diverges_from_payload":"diverges"`, and `grep -c` for the column's value over the whole transcript is **0**. Gates verified here: host **1,779 / 0 / 4 across 12 lines**, **197 routes**, drift clean with `audit.rs` still pinned at **2**, catalog **325 → 330**. **Credited**: the frontend's `serde(default)` for a skewed response defaults to `PayloadUnreadable` rather than `Clean`, because treating missing information as *nothing to see* is the sentinel-looks-like-data mistake — this project's own rule applied unprompted. **Noted, not required**: that rule cuts the other way too, since `PayloadUnreadable` asserts a real state and the honest default for *absent* would be a fourth `Unknown`; left alone because the branch is unreachable while the worker serves the wasm, and recorded so the next person needn't re-derive it. **One cleanup before the cut, half my fault**: **24 evidence files, 569,987 B, are committed in the repository root** (`0.109.0b-evidence/`, `188p2-evidence/`) instead of under `.git-exclude/review-request/` where every other round's evidence in this programme lives — because **my own handoffs write evidence paths without the prefix**, and the dev team took the wording literally this time after resolving it correctly every previous time. **And I missed it in my own last review**: I read `git diff --stat … | tail -22`, and evidence paths sort first (digits before letters), so `tail` cut exactly the twelve files I should have seen — the third `head`/`tail`-truncation mistake in this programme, and the reason §1.2 of that review said the directory "does not exist" when twelve of its files were already tracked. Fix: `git rm -r --cached` both, move them under `.git-exclude/review-request/`, and one line in `rfcs/handoffs/TEMPLATE.md` §10 so evidence paths are written in full. No history rewrite — a clean deletion is worth more than a force-push. |
| **SHIPPED in 0.110.0, 2026-11-27** | patch | **RUSTSEC-2026-0592 (`url`) — my own row had the cost wrong: the fix is a patch bump, not a blast radius.** Rowed 2026-11-25 as *"a dependency bump with its own blast radius"* behind a reachability check; reading the advisory's own text at the 0.109.0 cut corrects that. **Patched in `>= 2.5.9`** and `cargo update -p url --precise 2.5.9 --dry-run` moves exactly two crates (`url 2.5.8 → 2.5.9`, `form_urlencoded 1.2.2 → 1.2.3`) — a patch-level bump inside the same minor, not a semver event. The only behavioural change is that a `blob:` URL whose inner scheme is not `http`/`https`/`file` now returns an **opaque** origin instead of a tuple one, which cannot affect code that never calls `origin()` — and **`Url::origin()` is called nowhere in this codebase** (verified; note the advisory also names `url::quirks::origin()` as a second entry point, equally uncalled here). **So take the bump in the next cut and drop the reachability investigation**: it was the right gate for an expensive fix and is disproportionate for a cheap one. `0.109.0` shipped with `audit.yml` red for this, consciously, which `contributing.md`'s *no check blocks anything* permits — but a red check that stays red becomes a check nobody reads, so this is scheduled rather than rowed indefinitely. |
| **SHIPPED in 0.110.0, 2026-11-27** | patch | **RUSTSEC-2026-0543 — `chrono` 0.4.44 is unmaintained, and nobody had rowed it.** Found 2026-11-25 reading the full `Security audit` output at the 0.109.0 cut, where it sits beside the `url` advisory as a *warning* rather than a vulnerability — which is why two months of red checks (advisory dated **2026-09-14**) never produced a row. **Not ours to bump**: `chrono` is a transitive dependency of `worker` alone, so the fix is upstream or nothing. **The decision this needs** is not a bump but a disposition: either a dated `.cargo/audit.toml` ignore naming `worker` as the owner and this row as the reason — `audit.yml`'s own doc comment already describes that mechanism and says to create the file only when the first ignore is actually needed, which is now — or an accepted permanent red on an unmaintained-crate warning. **Recommendation: the ignore**, because an advisory we cannot act on and will not act on is noise that hides the next one we can, and the file's own entry is where the reasoning belongs. |
| **designed, ready to ride any cut with room** | **minor** | **F-5, F-6 and a third found measuring them — "the signal exists, the reader does not".** `.git-exclude/reviewed/f5-f6-the-signal-exists-the-reader-does-not.md`, 2026-11-23. The two oldest *open, rowed* security-review findings are the same sentence, and the machinery to close one of them was built six days ago for a different finding. **F-6 verified**: `clean_walk_refused_at` — RFC 184's strongest available signal that a wholesale rewrite may have happened — is stamped durably by `persist_result` and **reaches no reader**; `grep` across `admin/types.rs`, the route and the component returns nothing, so it lives in the KV blob and nowhere else. Fix is one `Option<i64>` through three layers plus two keys, rendered **beside the standing alarm rather than as its own state**, and **the copy is the design**: the literal fact (*"a clean walk was refused"*) reads as *"verification is broken"*, which is the opposite of the truth, so it must name the cause (the alarm is unacknowledged) and the action (acknowledge it and the next run can advance). **F-5 verified**, and **the obvious fix is wrong**: the notice must not go in the file — a CSV a spreadsheet opens must not carry a comment row and a JSONL stream must stay one object per line, so *corrupting the evidence format to carry a warning about the evidence is the wrong trade*. Instead: **tell the operator the 10,000-row cap before they click** (the form says nothing about it today — the best version of *"users must not be confused"* is the one where there is nothing to explain), put the marker **in the filename**, which is the one piece of metadata a browser download preserves, and keep the response header, whose reader was always an API client — the finding was that it was the *only* reader. **F-9, new, found while verifying F-5**: `build_export_filename` carries **one** of the query's six dimensions, so two exports of the same event kind with different subjects or date ranges produce **the same filename** — the browser writes `cesauth-audit-all(1).csv` and an operator's archive holds two evidence files that cannot be told apart, neither carrying the moment taken, the range covered, or the row count. Worse than F-5, because F-5 costs a surprise and F-9 costs the ability to say which export this is; fixed in the same breath, with the moment in UTC ISO-8601 (correct since 0.108.0 slice C) and the truncation marker. **Precedent to cite rather than re-derive**: `resolve_export_limit`'s `max_rows + 1` is exactly the `LIMIT 51` pattern I ruled for the tenancy panels, already in this file with its own doc comment explaining why `max_rows` alone *"looked correct and could never be true"* — the tenancy handoff should cite it. **Scheduling**: all three are Low, none is a vulnerability, all three are finished in design and cheap, so they are ballast for the first cut with room rather than a cut of their own. |
| **0.108.0 — SHIPPED 2026-11-18** | **minor** | **✅ RELEASED 2026-11-18, owner-authorized** — `0.108.0`, signed tag, CHANGELOG entry carrying the stop ruling's required operator language (which years rendered wrongly, and that archived audit exports should be re-exported) and the release's security answer: **F-7 closed and F-8 fixed, no new surface**. Gates captured green in `.git-exclude/release/0.108.0/`. The dev team also pushed `877be6a` unprompted after the review, fixing the leap-year-group rule's own attribution (0.107.0, not 0.108.0) — the one correction of mine that needed a tree change. **Slice A — RFC 188 Phase 1, the columns are checked and the console says so**: `rfcs/handoffs/188-audit-column-divergence/phase1-verifier-and-reader-handoff.md`. Closes **F-7** (Medium, open since 2026-11-13). The seven duplicated columns — `subject`, `actor`, `client_id`, `ip`, `user_agent`, `reason`, `request_id` — get cross-checked against the payload's own fields inside the existing walk; `created_at` is **declared uncovered** (no payload twin, by `0008`'s own design) and the other eight columns are already chain inputs, so the three buckets account for all **16** columns exactly, derived from the migrations rather than counted by hand. **Four scoping decisions on top of the RFC's nine**, each of which the reading of `persist_result` forced: **(S1)** a divergence does **not** set `valid = false`, because the chain really is intact and flipping it would make the console say "chain invalid" about an index problem — the same conflation F-7 is; **(S2)** therefore the finding must be **sticky**, and not optionally: the checkpoint still advances past a divergent row, so the next incremental run never looks at it again and *"a later run found none"* is the normal case while the row is still wrong — a clean run must refuse to clear a standing unacknowledged set, exactly as RFC 184 made it refuse to clear a chain alarm; **(S3)** acknowledgement is **per class with the class named explicitly** — `POST …/acknowledge` gains a **required** `class` field, absent or unknown → **400, never a default**, because one control clearing two different findings is how F-7 happened, and the surface-contract change gets disclosed; **(S5)** the console must distinguish **did not look** / **looked, found none** / **N diverge**, which needs its own `column_check_performed` flag rather than inferring "clean" from an empty list — RFC 184's `serde(default)` reasoning applied in the other direction. **Two stop-gates**: G1 the key table in both locales (with *what an operator does next* as the test each state's copy has to pass), G2 the gate's buckets **with the schema parse shown** — no hand-written column list. **The gate is the one that would have caught `actor`**: parse `audit_events`'s columns from the migrations, parse the verifier's own `CROSS_CHECKED_COLUMNS` const, and fail when a column is in no bucket, in two, or when a declared name has left the schema. **Out**: Phase 2 (the readers sourcing values from the payload), any change to `compute_chain_hash`, any migration, any repair tool, F-4/F-5/F-6. **Slice B — the formatter's real range and its clamp**: `rfcs/handoffs/111-date-rendering-policy/formatter-range-and-clamp-handoff.md`. Three statements in the tree disagree about one function that, since `0.107.0`, renders every visible timestamp in the product: `types.rs` calls negative-before-epoch *"a legitimate corner case for imported data"*, `util.rs` claims accuracy *"for years 2000-2099"* and says nothing about the `unix.max(0)` clamp on the next line, and the clamp's own test calls it *"defensive"*. So a value the type system calls legitimate renders as `1970-01-01T00:00:00Z` — **a plausible-looking date standing in for something else**, which is what RFC 187 D2 ruled out for the audit `actor` column. Decisions: the clamp **stays** (no importer exists; changing `days_to_ymd` for a hypothetical is unjustified) and that is recorded **as a decision**, with the dependency named where the person adding an importer will stand; **no behaviour change**, and a boundary-table test whose expected strings are computed independently of the function is the evidence. **⛔ STOP RULED + G1/G2 RULED + PHASE 1 REVIEWED 2026-11-18**: `.git-exclude/reviewed/111b-days-to-ymd-STOP-ruling.md`, `188-phase1-g1-g2-decisions.md`, `188-phase1-review.md`. **Slice B's stop condition fired and found a live arithmetic bug, not a documentation gap.** `days_to_ymd` (`core/src/util.rs`) omits the 1 March epoch shift the 400/100/4-year decomposition requires, so it returns the wrong civil date for **45.5% of all days** 1970–2200. I reproduced their sweep with an independent oracle and it matches to the digit: **38,381 of 84,371 days**, histogram `{0: 45990, 1: 33216, 2: 5110}`, 55 syntactically invalid dates. **What I added to the finding**: the affected years are *whole years* — **every day of 2021, 2025 and 2029 renders one day late**, plus 31 December of each leap year, while 2022/2023/2026/2027 are correct, which is exactly why nobody noticed and why `0.107.0`'s six new caller tests all passed (every one used `1_704_067_200` → 2024-01-01, a safe position — one anchor across a suite is one data point). And it is **41 minor versions old** (entered at `8fa597e`, first tagged `0.66.0`) and reaches **`audit_export.rs` (5 call sites)** and `cron_status.rs`, so **every archived audit export carries wrong dates for whole years** — evidence, not just screens. The chain itself was never affected: the hashes cover `ts` as an integer. **Rulings**: fixed **now, as slice C of 0.108.0 and first in it** (not a 0.107.1 patch — the fix is ~15 lines and the cut is days away, so a patch would shelve in-flight work to deliver no sooner); the test is a **sweep plus a round-trip property**, not an anchor; the CHANGELOG must name the wrong years and tell operators to re-export archives; **F-8** added to the security review (Medium, evidence correctness); and `contributing.md` gains the rule that a date test must sweep or cover all four positions of a leap-year group. Two corrections to their report (the `94_694_400` row is 1973-01-01 off-by-**one**, not 1972-12-31 off-by-two; and their new boundary test's comment still says the 2099→2100 pair *"is not"* wrong, which is one of the mismatches) — neither touches the finding, and all ten of the test's expected values verify independently. **G1 approved: 12 new keys, 1 reuse, two changes.** The columns-class acknowledgement gets **its own button text** (`AuditChainColumnsAckButton`) rather than reusing the chain class's: S3 made `class` required because one control clearing two findings is how F-7 happened, and two buttons reading *"Mark as acknowledged"* on one screen is that same defect at the UI layer. And `AuditChainColumnsMoreNote` stops restating the 50-row cap, a code constant — copy that repeats a constant drifts from it, which this project spent two cuts removing from `CHANGELOG.md`'s masthead. All eleven proposed values verified collision-free against the 314-arm catalog. **G2 approved as designed**: their two rejected alternatives are the right rejections — parsing `compute_chain_hash`'s signature would derive 6 of 8 names and hand-fill two, and computing chain inputs as the remainder would make any new column *become* a chain input, hiding the case the gate exists to catch. One more direction to demonstrate: **staleness** of a name in a *pinned* bucket, which neither log exercises. **Phase 1 accepted with one required change**: the chain of agreements is four links and three are pinned mechanically — the fourth, the const against the seven hand-written `if` comparisons, is held only by a test **whose own column array is also hand-written**, so a future column added to schema+const+struct with the `if` and the array both forgotten is silently unchecked with every pin green. Fix: iterate `CROSS_CHECKED_COLUMNS` in the test, and give `tamper_set_column` an `"actor"` arm first (it panics on it today). Verified: host **1,762 / 1 / 4 across 12 lines** with the single failure being the STOP's own deliberate one, 197 routes unchanged (S4 held — no new route for the second ack class), reconciliation 164/162, ceiling 103/65/69, negotiation 13/13, timestamp 24/15, and no `audit column coverage` line yet, consistent with T8 withheld. **Credited**: `--no-fail-fast` flagged rather than silently substituted; `merge_column_divergences` tested as a pure function including a case my handoff never named (a full re-walk rediscovering an acknowledged divergence must not un-acknowledge it, or the next manual verify would quietly undo an operator's acknowledgement); the column merge placed before the chain-alarm branch so a standing alarm cannot suppress a new finding; and declining to pre-empt the CHANGELOG. **Two record items to land with T6**: the F-7 disposition already claims the divergence is *"console-visible in both locales"* while T6 is withheld, and its `Surface:` line cites line numbers this slice's own edit moved. **✅ ROUND 2 ACCEPTED 2026-11-18 — all three slices closed, 0.108.0 ready for authorization**, `.git-exclude/reviewed/0.108.0-round2-review.md` (`c8e512b`). **Slice C's fix verified over a range ten times wider than the ruling asked for**: I transcribed the new `days_to_ymd` (Hinnant's `civil_from_days`) and swept it against Python `datetime` over **2,932,897 days, 1970-01-01 → 9999-12-31 — zero mismatches, zero invalid month/day**, plus all six named regressions correct (including 2025-11-13, in the year that was wholly wrong, and the month-13 case) and all ten boundary anchors re-verified. **One note on the suite**: the round-trip property proves *self-consistency*, not calendar correctness — both transcriptions carry `719_468`, so a shared constant error would cancel — and what pins absolute correctness is the ten-anchor table plus the six regressions; the suite needs both, and now has both. **The gate fails four distinct ways**: their three plus one I added — a column in two buckets (`FAIL: column 'reason' is in 2 buckets (chain_input, cross_checked) -- a contradiction`), and I re-ran the required staleness direction myself (`created_at` removed from `0008`'s CREATE TABLE → its own distinct message). Every mutation restored byte-identically. **G1's two changes landed verbatim** (`AuditChainColumnsAckButton` with its own text; the more-rows note no longer restating the 50-row cap — 0 grep hits), **Phase 1's last unpinned link closed** (the per-column test iterates `CROSS_CHECKED_COLUMNS`, with the `"actor"` arm added to `tamper_set_column` first), and `columns_status_badge` matches `(false, _)` first so an old blob's default can never read as clean. **HTTP evidence proves the three design claims on the wire**, not just in unit tests: `last_run_valid: true` **alongside** a reported divergence (S1), `class=columns` acknowledging while the divergence **stays standing** (S2) and the chain-class field stays untouched (S3), absent `class` → 400 **with no write, confirmed by re-reading chain.json**, and the new audit event written with the acting admin as actor. Gates: host **1,769 / 0 / 4 across 12 lines, zero failures**, migrate **39**, **197 routes**, `drift-scan` clean with the new **audit column coverage 16 — 8/7/1** line. **Two corrections, one of them mine**: the key count is **11, not 12** (catalog 314 → **325**) — the G1 submission's prose said eleven while its table listed ten, **my ruling added my new button to their reported eleven instead of their actual ten**, and the report inherited it; that is the **fourth** architect-side count slip this cycle and all four are the same move, arithmetic on a reported figure instead of counting the thing. And `contributing.md`'s new leap-year-group rule says *"0.108.0 slice A added six caller assertions"* when those landed in **0.107.0** — one word, and it matters because the rule's authority rests on that example being checkable. | |
| after 0.108.0 | patch | **The CSR bundle grew 12,841 B for a cut whose visible surface was 11 catalog keys and one console section — 8.5× the per-key cost `0.106.0` measured for 33 keys (+1,516 B).** Recorded at the 0.108.0 cut as a question, not a cause. The frontend links `cesauth-core` and **does not call the verifier** (the only mention in `crates/frontend/src` is a doc comment), yet this cut added 742 lines across nine core files — `verifier.rs` +234, the new `payload.rs` with its own `serde` derive, `ports/audit_chain.rs` +86, `admin/types.rs` +20. **The checkable question**: is dead-code elimination leaving the verifier and its `serde_json` paths in the wasm? Two ways to answer — symbol-level sizing (`twiggy top` on the release artifact, or `wasm-objdump`) to see what is actually linked, or feature-gate the verifier out of the wasm target and re-measure. **Why it is worth answering rather than absorbing**: the budget is 2,621,440 B and this cut took it from 34% to 35%; at 12 KB per feature cut the headroom is ~140 cuts, which is fine, but *not knowing which 12 KB* is how a budget stops being a control. Pair it with the observation that every release since 0.104.0 has reported a bundle delta without once attributing it to a named cause. |
| **0.107.0 — SHIPPED 2026-11-18** | **minor** | **✅ RELEASED 2026-11-18, owner-authorized** — `0.107.0`, signed tag, CHANGELOG entry dated to the tag day; the release rubric's security-answer path list does **not** fire this cut (no `routes/`, no listed `core/` module, no `migrations/`) and the entry says so **and** answers anyway, because the audit viewer's time column is a surface operators read for integrity. Gates captured green in `.git-exclude/release/0.107.0/`. Root `CHANGELOG.md` is **49,124 B, 60% of the now-gated 81,920-byte budget**, holding six minors. **Two slices, one theme: a documented rule, actually enforced.** **Slice A — the canonical formatter, actually canonical**: `rfcs/handoffs/111-date-rendering-policy/canonical-formatter-conformance-handoff.md`. RFC 111's Status line claims *"`format_unix_as_iso8601` is the single formatter, per-file legacy formatters removed"* (v0.73.0); the tree disagrees in **fifteen** places. Measured at `996cd22`: **`pages/operator/audit.rs:372` renders a raw epoch integer under the column keyed `時刻 (UTC)` / "Time (UTC)"** while its sibling screen `audit_chain.rs:219,230` formats the same kind of value correctly; **two per-file formatters survive** (`pages/sessions.rs:209`, `pages/operator/clients.rs:82`) and neither emits ISO-8601 — both render `2024-01-01 00:00`, no `T`, no seconds, no `Z` — while `templates/security_center.rs:268-269` shows **the same session timestamps** through the canonical formatter, so two security surfaces disagree about one user's data; and ten more raw-epoch sites sit in templates no route reaches today. **0.106.0's own R1 ruling is half of this**: it made the clients column say `(UTC)` while the cell under it stayed non-ISO, and said so at the time. **The instrument that should have caught all of it**: `admin/tests.rs:520-562` is a module named `rfc_111` whose comment opens *"Every visible timestamp in cesauth goes through `format_unix_as_iso8601`"* and whose four tests pin the formatter in isolation and **no caller at all** — the universal claim is in prose, nothing asserts it. T1–T4 convert; **G1 rules the gate's population** (vocabulary + census + named exemptions, derived structurally — the architect's own first `ts` matcher returned 44 hits including `pts`, `tstatus_url` and `role_assignments`); T5 adds the **caller** assertions the suite has never had, including a negative (`!html.contains("1704067200")`); T6 is the gate RFC 111's own acceptance listed and nobody built (`from_unix_timestamp` zero under `crates/frontend/src`, plus a census line in the negotiation gate's shape, both failure directions demonstrated); T7 corrects RFC 111's Status, its stale `+00:00` examples, and that module comment. **Visible change for end users** at `/me/security/sessions`, in both locales. **Slice B — the CHANGELOG budget, actually enforced**: `rfcs/handoffs/028-changelog-roadmap-volume-policy/changelog-budget-gate-handoff.md`. Root `CHANGELOG.md` is **99,916 B** against RFC 028's ~80 KB, a quarter over; the split tool has **three recorded defects** and has never been run on a real split (both previous splits were hand-done, which is why the defects survived two chances); the §Step 6 gate specified in full as runnable bash **does not exist**. Fix the tool (the invalid README `sed` whose failure is swallowed by `|| true`, the duplicated `## Older releases` block, the root-relative links — **zero instances in this range**, said so the fix is not mistaken for a tested one), split **0.93–0.101** (59,265 B out, root → ≈39.4 KB, 49% of budget, ~42 KB headroom ≈ six releases at this cut's entry sizes), build the byte gate, and delete Requirement 1's stale five-minor figure — the figure the 2026-11-07 note already ruled was derived **from** the budget rather than beside it. **ROADMAP.md gets no gate, by decision**: it is **414,711 B** against its ~40 KB budget, **10.1× over**, up from the 134 KB RFC 028's note recorded, and its remedy is per-row condensation RFC 028 calls *"judgement rather than a shell loop"* — a gate red on the day it lands is worth less than an honest row. **✅ G1 RULED + BOTH SLICES REVIEWED 2026-11-17**, `.git-exclude/reviewed/111-formatter-g1-decision.md`, `111-formatter-review.md`, `028-changelog-budget-review.md`. **G1: the population is 23, approved as submitted — and my 15 was low by 8 for exactly the reason my own handoff warned them about.** `UnixSeconds` (`core/src/types.rs:32`) is `pub type UnixSeconds = i64`, so my textual `: i64` census could not see a field declared with the alias; `created_at` alone went 6 → 37 occurrences once it counted, and four of their eight additions are alias-typed fields on `Subscription`, `OrganizationMembership` and `RoleAssignment`. They found that blind spot **in their own first parse** and re-ran before trusting it. Two more corrections, both mine: the **live** count is 9 not 5, and there were **seven** stale *"(unix)"* labels, not the one I named. I re-derived the vocabulary (117 names) and swept all of them across `crates/frontend/src`: **59 lines came back unexplained-by-formatting and every one is a false positive their §1 already names** — zero render sites remain. **Slice A accepted**: 24 production calls across 11 files, both per-file formatters deleted, `from_unix_timestamp` and hand-rolled date strings at **0**, `(unix)` at **0**, host **1,737 / 0 / 4 across 12 lines**, migrate **39**, **197 routes**, ceiling **103 / 65 / 69** unchanged exactly as predicted, G2 two × 200 with formatted cells and **0** token matches, and slice A's own gate correctly **withheld** pending this ruling. **One round-2 item**: RFC 111's new Status amendment is accurate about the defect and wrong about its history — measured against the tags, `crates/ui/src/admin/overview.rs:94,99,129` **already rendered raw epochs at tag `0.73.0`**, while the two per-file formatters arrived *later*, with CSR migrations (`a606c2f`, tagged `0.79.3`; `357c7f6`, just before `0.92.0`). So RFC 111 did remove the formatter it named; the claim was false anyway because **its acceptance criteria grepped two spellings and claimed a class** — a raw `{ts}` interpolation matches neither — and the pattern then **regrew twice, each time a screen was rewritten**, which is the strongest argument for the gate and the one the current wording loses. Also: their §3 says ten new tests, the diff has **six** (their own gate table has it right). **Rowed**: the canonical formatter's `unix.max(0)` clamp now reaches 24 sites and silently rewrites every pre-1970 timestamp to the epoch, while `core/src/types.rs:28-31` calls negative-before-epoch *"a legitimate corner case for imported data"* — two documents in one crate disagreeing, and a value that looks like data where data is missing is what RFC 187 D2 forbade for the audit `actor` column. **Slice B accepted**: the moved range **59,836 B byte-identical**, kept entries **36,144 B byte-identical** against the real baseline, 99,916 − 40,081 = 59,835 = moved − 1 B of preamble growth, archive 60,007 B = moved + 171 B of header, one `## Older releases`, zero duplicate headings, index row and the *"Current releases (v0.102.0 and newer)"* sentence both updated, budget gate **41,057 / 81,920 (50%)** and **it fires** — I padded my own copy to 105% and got exit 1 with the remedy block. **They found a fourth defect by actually running the tool** (that sentence was never updated by the script; both previous splits fixed it by hand and never folded it back), **re-ran the whole split clean from `b03fc9e`** rather than report a half-hand-patched result, and caught their own instinct to strip the last entry's trailing `---` by checking the file's convention instead of the single case. **My own moved-bytes prediction was 571 B low** and their byte-identical diff is the proof that matters. **One round-2 item**: the gate's remedy says `<oldest-minor-to-keep>` while the tool takes `<split-from-version>` meaning *that version and older*, so following the failure message literally archives one more minor than intended. **ROUND 2 REVIEWED 2026-11-18**: `.git-exclude/reviewed/111-formatter-round2-review.md`, `028-changelog-budget-round2-review.md`. **Slice B accepted and CLOSED** — remedy text names the tool's real contract (verified by firing the gate on my own padded copy), typo fixed, and the ROADMAP row now states ≈423 KB *and* points at `drift-scan`'s own line as the authority, so the row never needs re-measuring to stay true. **Slice A: everything accepted except the gate's third check, round 3 required.** The raw-field check's `arith_ctx` regex includes `[<>]=?\s` and is tested against the line **with its trailing newline**, so **every line ending in `>` is treated as a comparison and skipped** — which is every HTML render line in this codebase, in both the `view!` macros and the `format!` templates, and the shape of census site #1. Demonstrated on the real tree, one character apart, restored exactly: adding `<td>{client.created_at}</td>` to `clients.rs` (new raw cell, formatter count untouched) leaves the gate **green at 24/15**, while the same access written `let _probe = client.created_at;` fails and names the line. The count half still catches a *reverted* conversion (verified twice), so the gate is not useless — but a *newly added* raw render, the case the check exists for, passes clean. **The gate reproduces, in its own matcher, the defect it was built to catch** — the sentence their own §1 wrote about RFC 111's acceptance criteria. Second item: `KNOWN_TIMESTAMP_FIELDS` omits `ts`, `last_verified_at` and `previous_taken_at` — the field names of **5 of the 23** census sites, including the audit viewer this slice opened with; all five accesses are already formatted, so adding the names costs and false-positives nothing. Third: RFC 111's new Status line says *"23 across 11 files"* — **my** wrong figure, which their §4 corrected to 15 and the tracked RFC still carries. **Third architect-side count this cycle** (15 vs 23 sites, 5 vs 9 live, 11 vs 15 files); each time the method was the difference. **Credited**: their first version of that check matched only the format-string pattern and let a planted `format!("{}", e.occurred_at)` through — they found it by planting a regression against their own gate and fixed it before reporting; the 4-line window for `Option` arms is right for the same reason; the exemption staleness check fires (I renamed an exempted field in a scratch copy and got exit 1); and both reverted-conversion directions fire. Round 3 is the regex fix with **mutation F as its acceptance test**, three field names, and one number in the RFC. **✅ ROUND 3 ACCEPTED 2026-11-18 — slice A closed, both slices done, 0.107.0 ready for authorization**, `.git-exclude/reviewed/111-formatter-round3-review.md`. `arith_ctx` keeps only the two-sided `\s[<>]=?\s` and tests `line.rstrip("\n")` — **both halves**, since dropping the one-sided form alone would have left a line ending `> ` reproducing the bug. Re-proved with **mutation F** (the acceptance test I set: now exit 1, names `clients.rs:394: .created_at`) plus three the report does not claim — **H**, an HTML-shape raw cell using one of the three newly-added names, fails and names `audit.rs:373: .ts`, proving the regex fix and the vocabulary together on the very site this slice opened with; **I**, a genuine spaced comparison, still passes, so the fix did not trade a blind spot for a false alarm; **J**, the same comparison written unspaced, false-positives — a limitation and the right trade, since `rustfmt` rewrites that shape and the message tells the author what to do. Vocabulary now the census's own **16** names, and the comment says what the list *is* (*"not a generically 'known' one"*) and how the three missing ones were found — *by checking the vocabulary against the census table rather than trusting the list already written* — which is the lesson of the slice, placed where the next reader will be standing. RFC 111's Status now reads *"23 across 15 files"*, so my wrong figure is out of the tracked record. **The gate now fails five distinct ways**, each demonstrated by someone: reverted conversion (count, ×2), new conforming site (count), raw access in binding shape, raw access in **HTML** shape, stale exemption. Three rounds because the first two matchers each reproduced in miniature what RFC 111's own acceptance criteria did in v0.73.0 — check some spellings, claim a class — and what broke the pattern each time was planting a regression in the shape the codebase actually writes. Verified here: host **1,737 / 0 / 4 across 12 lines**, migrate **39**, **197 routes with all seven coverage figures identical**, `drift-scan` exit 0 (timestamp **24/15**, ceiling **103/65/69**, negotiation **13/13**, reconciliation **163/161**, changelog budget **41,057 / 81,920**), change set **24 paths**, nothing outside the two slices. Stated rather than implied: the work is uncommitted, so there is no round-2 boundary to diff — I verified the end state, not the claim that only two files moved this round. |
| ~~needs scoping, mine~~ **RULED 2026-11-18** | — | **The 253 unreachable i18n literals are ruled, per file: none get translated, and they split three ways rather than two.** `.git-exclude/reviewed/i18n-dead-template-liveness-ruling.md`, done during 0.108.0's implementation rather than as a dispatch. Method: for each file, which live route replaced it, **what that route's `.json` endpoint actually serves** (`csrf_json()` alone is the tell), and what the CSR component renders panel by panel. **Class 1 — delete (5 files, 62 literals)**: the whole `tenant_admin/` set, because that family's CSR screens fetch real payloads and render what the templates rendered — the case the migration finished. **Class 2 — keep, never translate (4 files, 81)**: `admin/{safety,config,cost,alerts}.rs`, whose CSR replacements render `ConsoleNotImplementedNote` in both locales; translating a parked implementation RFC 161 will rewrite is work deleted twice. **Class 3 — the live route shows less, and the template is the only implementation (5 files, 110)**: see the two findings below. **The §5.3 successor slice therefore carries 536, not 789**, and the Class 1 deletion is a separate mechanical cut with no copy decision and no G1. **Correction to my own earlier row**: it said thirteen files; it is **fourteen** — `tenant_admin/invitations.rs` carries 0 ceiling literals, so it fell out of a count I took from the literal totals instead of the file list. |
| ~~needs the owner's scope decision~~ **DECIDED + PLAN AUTHORIZED 2026-11-23 — queued for 0.110.0** | **minor** | **Is the tenancy console finished? No, and the owner ruled to finish it.** `.git-exclude/reviewed/tenancy-console-unfinished-migration-decision.md`, 2026-11-23, with the evidence and a recommendation (**unfinished; finish the overview first**). Two live screens render a fraction of what they were built to show: `/admin/tenancy/tenants/:tid` serves **only a CSRF token** and renders four action links and nothing about the tenant, while `/admin/tenancy` serves one counter. **The part I had not measured until now**: half the port already exists — `read_counts`, `read_plan_breakdown` and `scalar_count` in `routes/admin/tenancy_console/overview.rs` hold the SQL for all six counters and the plan breakdown and **nothing calls them**; six of the seven `cargo check -p cesauth-backend` warnings for that crate are this file. Dated: the caller went away at **`580eeba`** (RFC-115 Phase C, first tagged **`0.80.0`**, 2026-07-07) — **28 minor versions**. The compiler has said so on every build since; `dead_code` is warning-only here because RFC 157 gated `unused_imports`/`unused_variables` and left this class alone deliberately, so this is a reading problem rather than a lint problem. **The two screens cost differently**: the overview is *wiring* (the SQL is written and once worked), the tenant detail is *medium* (nothing of its backend half survives; its unreachable template is the specification). **Done unprompted in the tree**: both route docs, which described behaviour that stopped at `0.80.0` — `tenant_detail.rs` no longer claims a fan-out it does not do, `overview.rs` no longer calls itself a counters page without qualification, each naming what is actually served, where the unrendered content lives, and **not** to delete the dead functions to clear warnings, since that would turn an unfinished screen into one nobody knows is unfinished. `routes/admin/console/overview.rs:3-8` has met that standard since the same migration; these two now do too. **Either answer is defensible and both need recording**: finish it (two slices, each with a G1 key table, and the §5.3 accounting moves as the copy is keyed on the way in), or declare it finished as designed and delete deliberately (three functions, three structs, two templates, their ceiling rows — another **71** literals off the debt on top of Class 1's 62). What is not defensible is the silence, which the doc fixes have now removed. **✅ DECIDED by the owner 2026-11-23: finish it.** Not dispatched — `0.109.0` is in flight. **Read as console-wide, stated rather than widened silently**: a third screen has the same shape, so leaving it would mean the next person asks this question about the same console. **Three findings from measuring the copy surface afterwards.** (1) **The tenant list renders a Rust enum's `Debug` name to operators** — `pages/operator/tenancy.rs:107` is `<td>{format!("{:?}", t.status)}</td>`, so the cell reads `Active`/`Suspended`/`Deleted`, unkeyed, unlocalised, and silently re-worded by any future rename; **the i18n ceiling cannot see it** because it is a formatter, not a literal, which is how four i18n slices walked past it. (2) **The overview template carries a documentation essay** — about half its 24 literals are an *"About this surface"* / *"Making changes"* explainer with pointers to the JSON API and the runbook; **ruled out of scope**, because it is documentation that belongs in `docs/src/expert/` and translating a prose essay onto a landing page is work we would delete later. (3) **The tenant-detail template carries two defects that must not be ported as-is**: a malformed `POST /api/v1/tenants//subscription` (empty interpolation slot) and a stale *"(route lands in 0.9.0)"* note. **Plan**: slice 1 = the overview's counters + plan breakdown, the list's **Created** and **Id** columns, and keyed status values (small — the SQL exists, and six compiler warnings clear as a side effect rather than the goal); slice 2 = tenant detail's fan-out, JSON shape and three panels (medium, its own cut). Each needs a G1 key table, and **the coupling**: those keys move the §5.3 accounting — the three files' **83** ceiling literals stop being *"Class 3, do not translate"* and become converted copy, leaving `admin/{overview,operations}.rs` (27) as what remains of that class. **Correction carried into this row**: it previously said the CSR list *"dropped status and the created timestamp"* — wrong on both halves; the list has four columns **including Status**, and what it lacks is **Created** and **Id**. Fifth count-or-content slip of this cycle, and the first I caught before asserting it twice. **🔍 SELF-REVIEWED 2026-11-23 against the owner's two standards, and my own plan failed them twice**: `.git-exclude/reviewed/tenancy-console-plan-self-review.md`. Nine findings; **two are defects the plan would have shipped**, both on the *"users must not be confused or misunderstand"* half rather than the engineering half. **(F-a, certain)** `TenantStatus` has **four** variants — `Pending`, `Active`, `Suspended`, `Deleted` — while `read_counts` matches three and swallows the rest with `_ => {}`, and `OverviewCounts` has **no pending field**: the counter panel would show three numbers that each look right and **silently fail to sum to the tenants that exist**, on a page whose only job is to count. **(F-b, certain)** every count is `scalar_count(...).unwrap_or(0)` with `Result<_, ()>` and `.unwrap_or_default()`, so a D1 outage or a renamed column renders **0 organizations, 0 groups, 0 active plans** — indistinguishable from a young deployment. That is the *"a sentinel is a value that looks like data"* ruling (RFC 187 D2) and the formatter-clamp decision (0.108.0 slice C) for the **third** time in one shape. **The root error is one sentence I wrote and then reasoned from**: *"the SQL is written and once worked"* — the same claim class as RFC 111's *"per-file legacy formatters removed"*, false on the day it was written. **Also found**: status is rendered three different ways across this console (template badge words, the list's `{:?}`, subscription lifecycle words), so *"key the status values"* would have minted three drifting key sets instead of **one shared enum→`MessageKey` mapping** pinned by an exhaustive match; the tenant-detail empty state I was about to port tells operators to **insert a row directly into `subscriptions`**, which no UI should advise; my plan said nothing about **authorizing** the five new reads (the template gated actions by role, the data got no decision) and nothing about **capping** the unbounded members/organizations panels against five serial D1 round-trips; and I had ordered the slices cheapest-first, which is my convenience, when the screen that answers nothing is the one an operator opens with a question. **Revised plan (review §3), reordered by user harm**: slice 1 one status vocabulary + the list's `{:?}`/Created/Id; slice 2 tenant detail with the empty state, authorization and pagination decided in the handoff *before* the JSON is widened (the API returns data, the view renders words — *"none (evergreen)"* is presentation); slice 3 the overview last, counters **designed not inherited**, `pending` accounted for, and **no count rendered as zero on failure**. Verified while reviewing: `groups.status` and `plans.active` do still exist, so F-b is a risk for those three queries rather than a certainty — F-a is the certainty. **The rule out of this, for my own scoping**: when a plan proposes resurrecting code, read what the code does before costing it — the cost of resurrection is the cost of the audit, not of the wiring. **✅ REVISED PLAN AUTHORIZED by the owner 2026-11-23, and the five questions the self-review opened are now settled**: `.git-exclude/reviewed/tenancy-console-design-decisions.md`, so the 0.110.0 handoffs transcribe decisions rather than invent them and the dev team is never the first person to decide a policy question. **D1 — authorization: the policy already existed and I nearly re-invented it.** `AdminAction::ViewTenancy` (`admin/types.rs:152-166`, v0.7.0) already says read access to tenants/orgs/groups/role-assignments/subscriptions is open to **every valid role** because an admin token has already crossed a trust boundary, and `ManageTenancy` (Operations+) already gates the mutations `tenant_detail.rs:55,96` use. So F-f was half a false alarm — my own lesson, *check whether the rule exists before ruling* — and half a real gap: **`page_json` gates on nothing but authentication** (`resolve_admin` checks no `AdminAction` at all), which is indistinguishable from the policy today only because every role passes, and would stay wrong silently if a lower role were added. Every data-carrying `page_json` now gates explicitly on `ViewTenancy`. **D2 — cap, not a second pagination idiom**: 50 rows per panel, query `LIMIT 51`, say *there are more* when the 51st comes back; no cursor (the audit viewer paginates because an audit log is unbounded by design — a tenant's member list is not that shape) and no `COUNT(*)` for a cosmetic *"of M"*; the copy must not restate the cap, per 0.108.0's own G1 ruling. **D3 — the empty state offers the action or says nothing**: the subscription panel states the fact, offers the live plan-change route **if** the principal has `ManageTenancy`, and never prints an API call or SQL as a substitute for a control — *a console never tells an operator to edit the database*. **D4 — counters designed**: drop organizations, groups and active-plans (three queries, three numbers, no arrival question behind any of them); keep tenants-by-status with **all four variants plus the total**, so they visibly add up and F-a's defect becomes impossible rather than merely fixed, pinned by an exhaustive `match` with no `_` arm so a fifth variant is a compile error; keep the per-plan breakdown as the one aggregate that answers what an operator arrives asking. **D5 — all-or-nothing, never a zero**: no `unwrap_or(0)`, no partial success, the existing keyed `FetchFailed` path renders a failed read — *a panel of five numbers where one silently became zero is worse than a panel that says it could not be read, because the first is unfalsifiable from the screen*. **Third application of one rule** (RFC 187 D2's sentinel ruling, 0.108.0 slice C's clamp, now this), so it earns a `contributing.md` line next time a cut touches it: **a value that could be real must never stand in for a value we do not have.** **D6** — one `TenantStatus` → `MessageKey` and one `SubscriptionLifecycle` → `MessageKey` mapping in core, exhaustive, shared; no screen keys a status word of its own and `format!("{:?}", …)` never reaches a view again. The handoffs now decide only shapes: JSON field names, panel order, and each slice's G1 table. |
| after 0.108.0 | patch | **`/admin/tenancy` shows one counter where six and a plan breakdown were specified.** Same shape as the tenant-detail finding above, smaller blast radius: `/admin/tenancy.json` serves `{"tenant_count": n}` and the CSR overview renders that single number, while the unreachable template (`tenancy_console/overview.rs`, 24 literals) renders tenants active / suspended / soft-deleted, organizations, groups and active plans, **plus** a plan-breakdown table. Also unrecorded. Pair it with the tenant-detail decision: both are the same question — is the tenancy console finished? — and answering it once is cheaper than twice. Also outstanding from the same ruling: `admin/operations.rs` (4 literals) and `tenancy_console/tenants.rs` (12, the CSR list dropped status and the created timestamp) need the panel-level check Class 1's deletions get, to confirm which class they belong to. |
| **0.106.0 — SHIPPED 2026-11-17** | **minor** | **✅ RELEASED 2026-11-17, owner-authorized** — `0.106.0`, signed tag, CHANGELOG entry carrying the release's required security answer (**no new security-relevant surface**); gates captured green in `.git-exclude/release/0.106.0/` (host **1,732 / 0 / 4** across 12 lines, migration chain **39**, wasm32 backend check clean, clippy 0 errors, `cargo deny` ok in all four sections, **197 routes**, `drift-scan` clean with ceiling **103 / 65 / 69** and negotiation **13 / 13**). **Thirteen of thirteen** shell-rendering operator screens negotiate. The same cut corrected `CHANGELOG.md`'s own header, which claimed *"45 KB of the ~80 KB budget"* for a file now ~97 KB — rowed above as its own split. **✅ ROUND 2 RETURNED 2026-11-17**, `.git-exclude/review-request/185-slice3-screen5-round2-report.md`. The one required key, `ClientsColId` (`ID`/`ID`), added — `pages/operator/clients.rs:356`'s header now reads `{lookup(MessageKey::ClientsColId, locale)}`, both `lookup_completeness.rs` lists gained it, and the collision check found no existing key holding `ID` in either locale across all 313 arms, confirmed by running it rather than trusting the review's own forward-check. **Ceiling row 3 → 2** — the remaining two are exactly the §3 carve-out (`client_secret_basic`, `client_secret_post`); `confidential`/`public` were never in the matcher's count at all, since its filter drops all-lowercase literals before anything else, which is the correction the round-2 report's §5 makes explicit rather than repeating round 1's wrong explanation. **Gates re-run, the three the review named and nothing else**: host **1,732 / 0 / 4, 12 lines — unchanged**, exactly as predicted (the completeness walk is exhaustive, so one more key adds no test line); `drift-scan` ceiling **103 / 65 / 69, 0 violations** with the row at 2; negotiation **13 scanned / 13 negotiating, want 13**, untouched. No HTTP evidence re-run — the header renders from the same `lookup` call G2 already exercised. Original round 1 return follows. **✅ RETURNED 2026-11-17**, `.git-exclude/review-request/185-slice3-screen5-report.md`. T1–T7 landed per the G1 decision's 32-new/8-reused table, all four ruled-different values applied (`作成日時 (UTC)`/`Created (UTC)`, the markup-level warning separator, both secret-reveal headings naming the secret in Japanese too). **6 tracked files touched, matching §6's scope exactly** (`i18n/mod.rs`, `i18n/tests.rs`, `i18n/tests/lookup_completeness.rs`, `routes/admin/console/clients.rs`, `pages/operator/clients.rs`, `scripts/drift-scan.sh`), plus the new `screen5_placeholders.rs` for T6. **S1/S2/S3 landed exactly as designed**: `split_once("{name}").expect(...)` keeps the client name bold in both confirm sentences (the `.expect`, not a fallback, is deliberate — T6 makes the panic unreachable); `Revealed.verb: &'static str` became `heading: MessageKey`, `.replace("{name}", …)` with no bold-split since the source `<h2>` never had one; each three-fragment warning collapsed to one `lookup` call. **T6**: four tests, one per placeholder key, each asserting `{name}` appears exactly once in both locales — all four pass. **T7 shipped in the same cut**, not deferred: a new `drift-scan.sh` section enumerates every shell-rendering route file under `console/`/`tenancy_console/` and requires `resolve_locale` in each, failing if the scanned count moves off 13 or if any scanned file lacks it while the count still reads 13 — both directions verified to actually fire before landing. Confirmed clean: **13 scanned, 13 negotiating, want 13**. **One self-correction made before submitting, not left for review to find**: my own first draft of a doc comment used the bare word "verb" and quoted the two retired Japanese words directly, which would have made two of §8's own assertions report false positives against code that was actually already clean — reworded before the report went out. **Gates**: host **1,732 / 0 / 4, 12 lines** (+4, all T6); migrate-test 39 unchanged; route-contracts 197/all seven figures identical; drift-scan clean, same 103/65/69 headline. **Bundle declared not comparable, for the reason now established three times in this programme** (no local `wasm-opt`, local-vs-CI gzip has disagreed by 31–293 B for identical commits before); local-only figure (905,880 B gzip) and both files' sha256 recorded regardless. CI's `bundle-size.yml` is the authority once this lands. **G2**: the cheapest HTTP evidence in the programme, driven anyway — 3 requests (en/ja/absent) against `/admin/console/clients`, all 200, correct `<html lang>`/`<title>` each time, admin token redacted/never-echoed. Original G1 decision follows. **✅ G1 approved — 32 new keys, 8 reused, four values changed**, `.git-exclude/reviewed/185-slice3-screen5-g1-decision.md`. Both one-time-secret warnings land word for word; Q1's test for them — *an operator reading one screen and not the other still needs the whole consequence, so both say both things* — is the right one, and neither hedges *"cannot be shown again"*. **The count they could not close is mine**: their **52/46** is right and my 53/47 was high by exactly one, my lister's `>…<` capture across the `format!` at `:435` producing a bogus string — **an artifact I named in the handoff's own §2 and then failed to subtract from the headline**, which is how a known error reached a dispatched document. Their refusal to force agreement is what found it. **One correction the other way**: my §4 did name `TenantDeletionCancelButton`; what it got wrong was listing `SessionsLabelClient` as a reuse at all when S1 retires it, so **8** is right and my nine contradicted itself two sentences later. **Rulings**: `ClientsColCreatedAt` says the unit — `作成日時 (UTC)` / `Created (UTC)` — because the column renders a UTC value with nothing saying so and **screen 1 reverted exactly this** when the CSR rewrite silently turned `時刻 (UTC)` into `時刻`; the secret-warning body's leading space moves into the markup (screen 3 settled that whitespace in a catalog value is invisible to review and to the duplicate-text test — writing it as `␠` was the better half of the instinct); and **S2's Japanese headings must name the secret like the English ones do** — `クライアント「{name}」の再発行` says *client X's reissue* while the panel shows a **secret**, so the two locales would tell an operator different things on a credential screen, the `GenericErrorOccurred` drift from last cut. **A third done-RFC claim the tree contradicts, found under R1 and rowed rather than fixed here**: RFC 111's Status line says *"per-file legacy formatters removed"* and two survive — `pages/operator/clients.rs:82` and `pages/sessions.rs:208` — neither emitting ISO-8601 (`2024-01-01 00:00`: no `T`, no seconds, no `Z`) against `i18n.md:46`'s policy, with `sessions.rs`'s own comment claiming *"For now emit ISO-8601"* about a format that is not. It changes rendered data in two files, wants tests and needs the RFC's record corrected, so it gets its own cut; the header's unit is copy, the formatter is behaviour. **Accepted as argued**: Q2's *"Yes, delete"* / *"Yes, reissue"* making the dialog's button answer the dialog's question, which is better than what I would have reached for; Q3's parse-failure key in the *"Failed to …"* family; and §2's two code-shape notes, including that **S2 needs no bold-split** — verified in source, the `<h2>` never wrapped the name in `<strong>`. **Re-ran on the ruled set**: zero collisions in either locale across all 281 arms, and all four placeholder keys carry `{name}` exactly once in both locales — T6 still has to exist, because the ruling protects today's values and the test protects tomorrow's. Original dispatch follows. **RFC 185 §5.3 screen 5 — the OIDC client manager, the thirteenth and last shell-rendering operator screen, plus the gate that keeps all thirteen negotiating**, `rfcs/handoffs/185-multilanguage-is-required/slice3-screen5-clients-handoff.md`. **53 occurrences, 47 distinct, 9 keyed, 38 new — becoming ~32 keys**, the largest copy table since screen 2's 31. `GenericErrorOccurred`, minted last cut *for this file*, already covers `:126`: that ruling has paid for itself. **This is the only slice whose code shape must change, and the three reasons are named with their fixes.** **S1** — two sentences are wrapped around interpolated markup (`"クライアント "<strong>{label}</strong>" を削除します。…"`), which is only a sentence in Japanese word order; one key per sentence with a `{name}` placeholder, the existing `lookup(...).replace("{seq}", …)` convention, and the value **split on the placeholder** to keep the name bold — with `expect`, not `unwrap_or`, because a fallback that drops the client name from a delete confirmation is worse than a panic. **And the prefix `"クライアント "` normalises to a string that matches the existing `SessionsLabelClient`** — reusing a field-label key as a sentence prefix is the exact trap S1 closes, so §8 carries it as a negative invariant (0 before, 0 after). **S2** — `SecretReveal.verb: &'static str` is `"再発行"` or `"作成"` dropped into `クライアント「{}」の{}`, a noun slot English has no frame for; the field becomes `heading: MessageKey` and the frame becomes two whole sentences. **S3** — three groups of adjacent literals are each one sentence the view macro concatenates. **G1 carries the most dangerous copy in the programme**: the one-time-secret warnings, where English that understates the Japanese costs someone a production credential. Also decided there: three words for *re-issue* and two for *delete* that cannot all map to one English value under the duplicate-text test, and a fourth failure phrasing (`応答の解析に失敗しました。`) that must join the *"Failed to …"* family. **T6 is the assertion nothing else makes**: each placeholder key contains `{name}` exactly once in **both** locales. **T7 is designed in the handoff rather than invented mid-cut** — enumerate the files under `routes/admin/{console,tenancy_console}/` that render a shell and require each to negotiate, pinning **13** and failing in either direction, so a route that stops negotiating and a new screen that never started both break the build. Today's enumeration: 13 files, 12 ok, `console/clients.rs` pinned — and that is T3. **If the copy review runs long T7 ships separately and says so**; what must not happen is T7 quietly disappearing. **Out**: the three `frame.rs` hardcoded `<html lang="ja">` and the ADR-013 harness inversion (that pin is now correctly annotated and belongs to the server-rendered admin cut), and the ~790 English literals. **Two loose assertions of mine caught before dispatch, which is three handoffs running**: §8's `SessionsLabelClient` check was 0 before and after as written, so it is now stated as the negative invariant it actually is; and `grep -n "verb"` would have matched `verbatim` in a test name, so it is word-anchored, with today's count (5 lines) given **✅ REVIEWED 2026-11-17 — accepted, one round-2 item**, `.git-exclude/reviewed/185-slice3-screen5-review.md`. Verified independently: catalog **281 → 313 arms, exactly +32**, the submitted G1 table diffed key by key against the tree showing **exactly the four ruled differences and no others**, **0** new in-locale collisions across all 313, all four placeholder keys carrying `{name}` once in both locales, **0** hardcoded `aria-label`/`title`/`placeholder` text (what the ceiling cannot see), host **1,732 / 0 / 4 across 12 lines** summed over the whole log, migration chain **39**, **197 routes** with all seven coverage figures identical to their log, `drift-scan` exit 0, and the G2 log carrying all three `lang`/`<title>` pairs with **0** token matches. **T7 verified by breaking it three ways** on a copy of both directories — a converted route losing `resolve_locale` (named by path), a well-behaved 14th shell-rendering file (count moves, still fails), and a route ceasing to render a shell — and all 13 confirmed to **call** `resolve_locale(&req)` rather than merely mention it. **The one defect: `<th scope="col">"ID"</th>` at `pages/operator/clients.rs:356`** — the ceiling's remaining **3** is right but the report's §5 explains it as *"the wire-format values"*; instrumenting `i18n_count_literals` shows the hits are `client_secret_basic`, `client_secret_post` and **`ID`**, a visible column header with no key while the other five in that `<thead>` are keyed, and `confidential`/`public` are not counted at all (the matcher drops all-lowercase literals). **Two of the three layers that missed it are mine**: my handoff never named the header, and my G1 decision approved a 32-key table without it. **Round 2 = one key** (`ClientsColId`, `ID`/`ID`, collision-free across all 313 arms — checked), ceiling **3 → 2**, §5's sentence corrected; the cut waits for it. **✅ ROUND 2 ACCEPTED 2026-11-17, no further rounds**, `.git-exclude/reviewed/185-slice3-screen5-round2-review.md`. Verified: **314 arms, +1**, `ClientsColId` → `ID`/`ID`, collision-free across all 314 (no other key holds `ID` in either locale); the instrumented matcher's remaining hits are **exactly** `client_secret_basic` and `client_secret_post`; ceiling **103 / 65 / 69, 0 violations** with the row **pinned** at 2 (the gate is exact-equality in both directions); negotiation **13/13**; host **1,732 / 0 / 4, 12 lines** unchanged; **5 files** touched and nothing else. Their diagnosis is sharper than mine was: *a check over a list inherits the list's blind spot* — the collision test, the value diff and the placeholder test were all correct and all three ran over a 32-row table missing a row, while the matcher was the only instrument reading the file. **0.106.0 ready for the owner's authorization.** |
| needs scheduling, mine | patch | **`CHANGELOG.md` is over RFC 028's ~80 KB budget by a quarter** — ~100 KB at the 0.106.0 cut — and the file's own header claimed *"45 KB of the ~80 KB budget"* until that cut corrected it. The budget is the half of RFC 028's rule that was **not** derived from anything else (the *"~5 minor versions"* figure was derived **from** it, per the 2026-11-07 note), so it is the half that still means something. **The split is its own cut**: move a minor range into `docs/changelog-archive/` split to a floor rather than to just under the ceiling, as the 0.92 split did (74,482 B → 30,034 B at the 0.95.0 cut); delete RFC 028's stale five-minor figure in the same commit; and build the gate RFC 028 Step 5 already specifies, since an unenforced byte budget is how this one went 21% over without anything noticing. Cadence is the driver, not entry length — releases per minor went 1.0–1.17 (v0.31–v0.49) → 2.90 (v0.70–v0.79) → 4.00 (v0.89–v0.92) while mean bytes per entry **fell**. |
| needs scheduling, mine | — | **§5.3 is not closed by the thirteen operator screens, and the remainder includes the sign-in page.** Measured from `I18N_CEILINGS` at `c55ba60` while reviewing screen 5 round 2, after the dev team's covering message claimed *"this closes RFC 185 §5.3"*: **65 files still carry 956 counted literals.** Breakdown — **789** across 44 files in the three server-rendered families (this is the *"~790"* row, now exact); **136 across 10 live, routed CSR pages with no slice plan at all**; 22 across the seven `components/` RFC 180 chrome files, **all dormant** (mounted by no page, already rowed); 1 in `templates/chrome.rs`; and 8 declared carve-outs under `pages/operator/`. The never-rowed 136 is not back-office code: `pages/security_center.rs` **31** and `pages/sessions.rs` **18** (every signed-in user), `pages/totp.rs` **17**, `pages/tenant_admin/*` **62**, and `pages/login.rs` **8** — **`/` and `/login`, the first screen anyone sees**. Thirteen operator screens negotiate; the sign-in page does not. **Scope the successor slice from this population**, and note that `login.rs` is reached before any session exists, so its locale comes from `Accept-Language` alone and ADR-013 Q1 (a stored preference outranking it) does not apply there yet. **Nothing may record §5.3 as closed**: it would be the fourth done-claim retracted against this tree, and the first we would have caught only after signing it. |
| after 0.106.0 | — | **The negotiation gate closes two directories, and the sentence shipped with it is wider than its own `find` roots.** Verified 2026-11-17 reviewing screen 5: repo-wide **22** files call `operator_json_api::shell(` or `leptos_html_shell(`; the gate scans **13** (`routes/admin/{console,tenancy_console}/`). Of the nine outside, two define the helpers and **six non-definers do not negotiate** — `admin/tenant_admin/json_api.rs`, `invitations.rs`, `me/security.rs`, `me/sessions.rs`, `me/totp/disable.rs`, `ui.rs`. That is the right scope for §5.3 and the wrong scope for the gate comment's claim that a *"thirteenth shell-rendering route landing without ever negotiating at all"* is now caught: a future operator screen placed anywhere else escapes it. **Widen the roots when the next family converts**, and in the same pass drop the gate's `case` exclusion of `leptos_shell.rs`/`operator_json_api.rs`, which cannot match anything the two roots return — dead code presented as load-bearing. |
| needs an RFC, mine to write | — | **Server-produced operator-visible error copy reaches a negotiated screen untranslated.** Found 2026-11-17 reviewing screen 5: `pages/operator/clients.rs::error_message_from_body` returns the backend's body verbatim whenever it is non-empty, so `op_error_response`'s English — *"unknown client"*, *"a client with that id already exists"*, *"storage error"* — renders inside `lang="ja"`. Pre-existing and **cross-cutting**: every console screen that displays a write failure does the same. **Not a copy slice** — those strings are the JSON API's error bodies, so changing them changes what an API caller receives (a surface-contract change), which means the wire contract is decided first and the catalog second. Screen 5's §3 named four wire values it deliberately left untranslated and should have named this fifth channel too. |
| after 0.106.0 | patch | **Two reused catalog keys now have names that lie about their scope.** `TenantDeletionColActions` is looked up on three screens (`tenant_admin/deletions.rs`, `pages/operator/tenancy.rs`, `pages/operator/clients.rs`) and `TenantDeletionCancelButton` on two; only one call site of each is a tenant deletion. The **values** are right and the reuse was mine to approve at screen 5's G1 — the defect is that a key named after the first screen that needed it becomes a wrong name the second time it is reused, and this catalog's reuse rate is climbing with every slice. Mechanical rename (`CommonColActions` / `CommonCancelButton`, the enum, the `lookup` arm, **both** `lookup_completeness.rs` lists, every call site), **no rendered change**, belongs in a tidy-up cut rather than in a copy slice. |
| **0.105.0 — SHIPPED 2026-11-15** | **minor** | **✅ RELEASED 2026-11-15, owner-authorized** — `0.105.0`, signed tag, CHANGELOG entry with the required security answer (**no new security-relevant surface**); gates captured in `.git-exclude/release/0.105.0/`. **Twelve of thirteen** shell-rendering operator screens negotiate; `clients.rs` is the thirteenth and `0.106.0`'s. **✅ ACCEPTED 2026-11-15 — awaiting the owner's authorization for the version bump and the tag**, `.git-exclude/reviewed/185-slice3-screen4-review.md`. Every G1 ruling applied; **21 of 21** HTTP requests driven and verified here (7 × `lang="en"`, 14 × `lang="ja"`, every `<title>` the catalog's exact value, **0** credential matches in the log); catalog **272 → 281 arms, exactly +9**; `screen3_titles.rs` green and untouched. **Their §4 finding is real and its diagnosis is the part worth keeping**: the three frames' hardcoded `<html lang="ja">` is not merely out of scope — **a test pins it**, `admin_fixtures_render_in_ja_only_per_adr_013`, under a fixture-table comment reading *"JA only per ADR-013"* — **and ADR-013 was amended 2026-11-11 to close exactly that deferral**, making console multilanguage required. The harness pins a policy the ADR retracted four days ago, which is the same deferral-hardened-into-settled-law pattern RFC 185 §2 found across nine documents, and it is a dated trap: the slice that reaches those frames meets a red invariant named after a revoked policy. **Citation corrected here** (comment + panic message now cite the hardcoded attribute and the amendment, and state that the table gains EN fixtures and the test inverts when RFC 185 arrives); **the inversion itself is rowed** for the server-rendered admin slice, because reversing a policy pin belongs to the cut that implements the policy. **Two of my own figures were wrong**: §8's fourth assertion predicted 7 where the command's population is 9 (`audit.rs`/`audit_chain.rs` have negotiated since screens 1–2) — my second loose assertion in one handoff; and T5 predicted `console.rs` → 0 while warning about the wrong file. The row is **4**, correctly: `retention_sweep` and its three siblings are cron identifiers, the same carve-out `chain_hash`/`seq` already have, and setting the row to the matcher's real count is what a value-based ceiling is for. **A gate this cut reveals we lack**: twelve routes now negotiate and **nothing asserts a converted route stays converted** — a revert to `Locale::Ja` would pass every gate here. The fix is the ceiling's own shape (a value-based list, failing when the set changes either way) and it is rowed as a gate design rather than smuggled into a screen conversion. **Security answer**: diff touches `routes/admin/`, so the question fires — **no new security-relevant surface** (`resolve_admin` untouched and still first, 0 routes/params/payloads moved, the `Accept-Language` parser untouched, and the skip link's new `escape()` is hygiene: the value it replaced was a compile-time constant). Previous round follows. **✅ RETURNED 2026-11-15**, `.git-exclude/review-request/185-slice3-screen4-report.md`. T1–T6 landed per the G1 decision's 9-new/10-reused table, all four of its ruled-different values applied (`GenericErrorOccurred`, the `⚠ 状態の確認に失敗しました` register join, the imperative disable note, sentence-case headings). **15 files touched, matching §6's scope exactly**: `git diff --stat` reads 15 (2 for T1, 1 for T2/T6 combined in `console.rs`, 7 for T3, 3 for T4, 1 for T5, plus `tenancy.rs` as the 15th for T6's own doc-comment pass). `SkipToMainContent` wired into all three `frame.rs` files with the `escape(lookup(...))` shape copied from `templates/chrome.rs:317`, where the decision found it already lived. **Found and named, not fixed**: all three frames' `*_for` functions take `locale` yet still hardcode `<html lang="ja">` two lines above the skip link — the same class of bug, same files, one attribute further than T4's stated scope; left alone rather than silently expanding the cut, since the handoff's own "blast radius zero today" note already explains why neither bug has shipped a visible effect (no production caller of either `_for` variant exists yet). **T5 measured, not assumed, and the surprise was in the file nobody was warned about**: the handoff predicted `console.rs`'s ceiling row would reach 0 and hedged only the three `frame.rs` rows against a possible double-count. Measured instead: `console.rs` lands at **4**, not 0 — the four cron-job identifiers (`retention_sweep`, `audit_chain_verify`, `session_index_audit`, `session_index_repair`) the matcher counts as English literals though they are KV-store identifiers, not prose, the exact carve-out the audit-chain screen already set for `chain_hash`/`seq`. Row set to the matcher's real count. The three `frame.rs` rows dropped by exactly one each, as hoped, not two. **Three of §8's own predicted outputs were wrong, each named rather than silently satisfied**: the "no Japanese" grep still finds tenancy.rs's one English sentence quoting a Japanese literal for provenance (screen 3's review asked to keep it); the `Locale::Ja` grep returns 3 hits, 2 of them comments narrating a replaced hardcode, not live pins; and `resolve_locale` is called from **9** files in the directory, not the asserted 7 — `audit.rs`/`audit_chain.rs` already called it since screens 1/2, and this slice's own delta is exactly the 7 named in its scope table. **G2**: all 21 requests (7 routes × en/ja/absent) over real HTTP, not a subset — all 200, correct `<html lang>`/`<title>` every time, admin token redacted/never-echoed, `screen3_titles.rs`'s 11 pins green and untouched throughout. **Gates**: host 1,728/0/4 unchanged (no new tests this screen); migrate-test 39 unchanged; route-contracts 197 identical; drift-scan clean, same 103/65/69 headline (every touched file was already "hit" at a nonzero count before and after). **Bundle declared not comparable, for the reason already established twice in this programme** (no local `wasm-opt`, local-vs-CI gzip has disagreed by 31–293 B for identical commits before); local-only figure and both files' sha256 recorded regardless. CI's `bundle-size.yml` is the authority once this lands. Original G1 decision follows. **✅ G1 approved — 9 new keys and 10 reused, their split, not my handoff's 10/9**, `.git-exclude/reviewed/185-slice3-screen4-g1-decision.md`. Four of the nine values changed, the rest land as proposed. **Their `SkipToMainContent` finding is right**: the key already exists (`mod.rs:363`, RFC 077), so T4's "one new key" was wrong and it is a tenth reuse — **but their evidence line refutes itself**. They reported it unused, citing a grep over `crates/frontend/src/ crates/backend/src/` that cannot print "only the declaration and its lookup arm" (both live in `crates/core/`, which it does not scan) — and the one hit it *would* print is `templates/chrome.rs:317`, where the key is **live**, reached from `login.rs` and `security_center.rs`. **That changes the work for the better**: the pattern T4 needs is in-repo and **escapes** — `escape(lookup(MessageKey::SkipToMainContent, locale))` into a placeholder beside `lang = locale.bcp47()` — which neither my handoff nor their plan mentioned, and which all three frames must now copy. **My own collision check had an eleven-key blind spot**: my parser required the two locale arms on consecutive lines, so it saw **261** of the catalog's **272** arms and I had been quoting 261 as the catalog's size. Their 272 is right. Rebuilt with a brace-matching parser (kept as `.git-exclude/reviewed/185-catalog-parser.py`) and re-run: **zero collisions for the ruled set and zero for their table as submitted**, so unlike screen 3's this list would not have failed the build. **Fifth matcher-narrower-than-its-question in this programme, and this one was mine, inside the check I added to catch theirs.** Rulings: sentence case holds for headings (`Safety Check` → `Safety check`, `cesauth Operator Console` → `cesauth operator console`, precedent `OperatorDashboardTitle` = `Operator dashboard`) and **R2's containment is case-insensitive**, a rule about wording rather than bytes; `ActionFailed` / "An action failed." becomes **`GenericErrorOccurred` / "An error occurred."** because the two locales were telling the reader different things *and* the key name described a category the value did not state — RFC 187's `Performer`-key/`Actor`-value lesson, two cuts old; the status-check failure joins the failure family as **`⚠ 状態の確認に失敗しました` / `⚠ Failed to check status`**, since screen 3 ruled one condition into one verb and a fourth verb family would re-open it; and `ConsoleTokensDisableNote` goes imperative. Two cited precedents corrected without changing an outcome: `✓ チェーン正常` is `AuditChainStatusValid`, not `AuditChainConsistencyMatch`; and their "no `⚠`-prefixed key exists" holds across all 272 arms, so this is the first. Dev team proceeds to T1–T6. Original dispatch follows. **RFC 185 §5.3 screen 4 — the operator console's seven components, the seven routes that serve them, and the last three Japanese literals outside `pages/operator/`**, `rfcs/handoffs/185-multilanguage-is-required/slice3-screen4-console-handoff.md`. **Scoped against a re-measurement, and `0.104.0` made it cheaper**: the ceiling row still says 44, my own `0.104.0` scoping said 17 new keys, and against the post-`0.104.0` catalog it is **33 occurrences, 21 distinct, 9 already keyed, 12 new** — screen 3's title keys now cover this screen's headings and nav links, and `OperatorConsoleBackLink` alone covers **six** occurrences of `← コンソール`. Two rulings take 12 to **10 new keys**: the four `…は未実装です(RFC 161)。` sentences collapse to **one shared key** (each screen's own `<h1>` already names it, and four bespoke translations would be written to be deleted when RFC 131 restores those screens), and `エラーが発生しました。` gets one shared generic-action-failure key **now**, because it recurs in `clients.rs` and this is the fourth near-duplicate failure message this programme has met. **A rule written down rather than re-litigated per screen**: a title may be shorter than its heading when the heading contains it — `安全性チェック` ⊃ `安全性` and `cesauth オペレーターコンソール` ⊃ `コンソール` both stay, each its own key. **The last three skip links come in**: `admin/frame.rs:219`, `tenancy_console/frame.rs:171`, `tenant_admin/frame.rs:213`, all `メインコンテンツへスキップ` — **which corrects a claim I signed into the `0.99.0` tag**, that the gate bounded the Japanese debt exactly. It did not; these three sat outside it. Blast radius zero today: all three frames already have a `*_for(..., locale, ...)` variant and **no production caller** uses it, so every live page still goes through the `Locale::default()` (= `Ja`) wrapper. **A third wrong assertion of mine, caught before dispatch**: §8 said "expect no output" for CJK in the converted file, and `console.rs` has **nine** Japanese doc-comment lines (`tenancy.rs` had five at screen 3) while `audit.rs`/`audit_chain.rs` have zero — so **T6 translates all thirteen**, which closes screen 3's rowed item and makes the assertion mean what it says. **`clients.rs` is out and measured so `0.106.0` does not start cold**: 53 occurrences, 47 distinct, 8 keyed, **39 new** — and three reasons it owns a cut: the **secret-reveal copy** (the highest-stakes operator strings in the programme), a **composed sentence with an interpolated verb** (`クライアント「{}」の{}`) that cannot survive translation as a frame, and sentences **split across source lines** so the distinct count overstates the sentence count. After `0.105.0`, **twelve of thirteen** shell-rendering operator screens negotiate; after `0.106.0` the parse finds no Japanese in the frontend outside test fixtures, and what remains is the **~790 English literals** under `admin/`, `tenancy_console/` and `tenant_admin/` — a different problem with no slice plan yet. **G1 stands**: 10 keys in two locales before any is written, with the both-locale collision check run first, since screen 3's table would have panicked the build on an English duplicate it had only checked in Japanese |
| **0.104.0 — SHIPPED 2026-11-15** | **minor** | **✅ RELEASED 2026-11-15, owner-authorized** — `0.104.0`, signed tag, CHANGELOG entry carrying the release's required security answer (**no new security-relevant surface**: `resolve_admin` still first and unchanged in `shell()`, 0 routes/params/payloads moved, and the only new input read is `Accept-Language` by a parser this cut leaves untouched). Full gate set captured in `.git-exclude/release/0.104.0/`. **Five of the console's thirteen shell-rendering screens now negotiate, up from two**, and the eight that do not pin `Locale::Ja` explicitly until their own bodies convert — A5's rule, kept as a parameter rather than a negotiation. **✅ ACCEPTED 2026-11-15 — the cut is complete and awaiting the owner's authorization for the version bump and the tag**, `.git-exclude/reviewed/185-slice3-screen3-review.md`. Every G1 ruling landed, including the two that changed their own submitted strings. **T6 holds under an independent reconstruction**: I rebuilt all eleven baseline literals with `git show 1be6103:<file>` rather than trusting the test's hardcoded strings — **ten byte-identical, the eleventh changed to exactly the ruled value**, which is the assertion protecting eight screens nobody asked to touch. G2's nine requests are real (all `200`, `lang="en"` with English titles under `Accept-Language: en`, `ja` and absent both Japanese) and the log carries **no credential material**. Host **1,728 / 0 / 4 across 12 lines** (+11, all T6), migrate **39**, **197 routes** unchanged, ceiling **103/65/69** with `tenancy.rs` 27 → 0. **One value differed from my ruled table by a trailing space — and the fidelity was theirs**: the literal they replaced was `"登録テナント数: "` and my transcription dropped the space. Resolved in place rather than by a round 4: the value is clean, the separator is an explicit text node in the markup, and the catalog says not to put it back — whitespace inside a catalog value is invisible to review and to the duplicate-text test, and the first thing a translation tool trims. **Three right numbers with wrong reasons, corrected so none is inherited**: the five CJK hits are doc comments, but the reason is that `tenancy.rs` is the odd file out (`audit.rs`/`audit_chain.rs` have had **zero** Japanese doc lines at every tag checked), not that the assertion was over-broad; `grep -rc "Locale::Ja"` → 10 is 8 call sites plus **two comments** in the already-converted screens, not "constants inside `operator_json_api.rs`" (a file neither scanned directory contains) — and §8 asking for a tree-wide count where the population is call sites was my looseness; and `wasm-opt` inflates **raw** wasm, not gzip, which tracks local-to-CI within **31 B** at `a96c067` and **293 B** at `5fa0ce0`, so their +996 B is mostly real code and CI on the release commit is the authority. **Security answer**: the diff touches `routes/admin/`, so the question fires — **no new security-relevant surface**, checked: `resolve_admin` still runs first and unchanged in `shell()`, 0 routes/params/payloads added, and the only new input read is `Accept-Language` by a parser `crates/backend/src/i18n.rs` this cut leaves **untouched**. Previous round follows. **✅ RETURNED 2026-11-15**, `.git-exclude/review-request/185-slice3-screen3-report.md`. T1–T6 landed exactly as the G1 decision ruled (20 new keys, 9 reused with 3 repointed, sentence-case English, the two create-tenant links merged into one key, Q1/Q2 exactly as decided) — **17 files touched, matching §6's scope to the file**, plus one new, untracked test file for T6. `operator_json_api::shell` takes `title_key: MessageKey` + `locale: Locale`; all 11 callers updated, 8 pinning `Locale::Ja`, 3 negotiating. `tenancy.rs`'s three components resolve every literal through `lookup` via `mounted_locale()` (screen 1's own pattern), all three `<main lang>` follow it. Ceiling row `27 → 0`; gate confirms `65` hit (−1), `69` entries, `0` violations. **T6**: a new sibling test file pins all eleven composed titles — ten byte-identical to the pre-cut literal (`git show 1be6103`), the eleventh (`console/overview.rs`) asserted against its new, deliberately different value with an explicit `assert_ne!` against the old one, so a revert is caught too. **G2**: `wrangler dev --local`, 9 real HTTP requests (3 routes × en/ja/absent), admin bearer via the `ADMIN_API_KEY` bootstrap path, all 200, live CSP nonces, `en` giving `lang="en"` and the English title, `ja`/absent both giving the Japanese form — the admin token appears 0 times in the saved log (response headers only). **§8's own predicted output was wrong, named rather than silently satisfied**: the "no Japanese literal" grep still finds 5 hits — all doc comments (module/function doc naming the component in Japanese, one quoting the retired literal for context), never rendered; the drift-scan matcher, which scans code not prose, independently confirms 0. **Gates**: host **1,728 / 0 / 4, 12 lines** (+11, all T6); migrate-test **39** unchanged; route-contracts 197/all seven figures identical; drift-scan clean. **Bundle declared not comparable, with the reason**: this machine has no `wasm-opt` on `PATH` and RFC 187 round 3 already found local gzip disagreeing with CI's for the identical commit — repeating that comparison now would repeat the mistake that round corrected; local-only figure (904,465 B gzip, sum-of-two-files) and both files' sha256 recorded regardless. CI's `bundle-size.yml` is the authority once this lands. Original G1 decision follows. **✅ G1 approved with rulings: 20 new keys and 9 existing reused, three of those nine with their Japanese repointed** — not the 24-new/5-reused table submitted, and not the 18+11 my own handoff implied, `.git-exclude/reviewed/185-slice3-screen3-g1-decision.md`. **The table as submitted would have failed the gate**: `ConsoleOperationsPageTitle`'s English is `"Operations"` and `OperationsTitle`'s already is, and `no_two_keys_share_text_within_a_locale` iterates **both** locales with exact equality. **They checked all eight titles against the catalog in Japanese only** — the same half-sweep they had just correctly charged my handoff with, one locale deeper; found by checking all 24 proposed values against all 241 catalog keys in both locales mechanically. **My own count was wrong again**: "four titles disagree with their `<h1>`" is **two** (`console/overview.rs`, `console/safety.rs`); I inferred four from the four RFC 161 placeholders without enumerating, the fourth figure I have asserted from a pattern instead of a parse in this programme. **Four of the eleven titles must engage an existing key, not one**: `ConfigTitle` (Japanese already identical) plus `OperationsTitle`/`TokensTitle`/`OidcClientsTitle` repointed to the live wording — minting is what fails the gate for one and produces case-only English splits no test can see for the others, and both shell components that read them (`OperatorShell`, `TenantAdminShell`) have **no caller anywhere**, so the values have no reader today. **What repointing costs is rowed, not hidden**: the mockups chose `運用` and `管理者トークン`, and RFC 131 owns adopting them, where heading, title and sidebar can move together. **English casing is sentence case, measured**: of 162 multi-word English values, 123 are plainly sentence case and all 39 with an inner capital are sentences containing proper nouns — which is the ruling that turns the `Admin Tokens`/`Admin tokens` near-duplicates into reuse decisions. **The two create-tenant links both point at `/admin/tenancy/tenants/new`**, so they become one key rather than two English names for one destination. **Q1's survivor is re-registered in both locales** (`テナント数の読み込みに失敗しました。` / `Failed to load the tenant count.`) because the specific key as submitted preserved in English the very split Q1 existed to close. Q2 takes option (a) (`コンソール — cesauth`), and records that the page has **three names today** — `コンソール` in the back link, `cesauth コンソール` in the title, `cesauth オペレーターコンソール` in its own `<h1>`. Final set re-checked mechanically: **0 collisions in either locale, no allowlist entry needed**. Dev team proceeds to T1–T6; G2 (live HTTP in both locales plus no-header for all three routes) still binding. Original dispatch follows. **RFC 185 §5.3 screen 3 — the tenancy console, and the shared operator shell that is the reason the remaining screens are shaped differently from the first two**, `rfcs/handoffs/185-multilanguage-is-required/slice3-screen3-tenancy-handoff.md`. **Scoped against measurement, not against the RFC's own figures, which are pre-gate-widening.** The gate's ceiling row for `pages/operator/tenancy.rs` is **27**; an independent parse agrees on 27 and resolves it to **22 distinct, 4 already keyed** (`OperatorConsoleBackLink`, `FetchLoading`, `Status`, `TenantDeletionColActions`), so **18 new body keys** — plus **11 title keys**, because **eleven routes share one shell helper that hardcodes `Locale::Ja`** (`operator_json_api::shell`, `grep -rn "operator_json_api::shell("` → 11). **29 strings in two locales is screen 2's proven size** (31). The shell takes the locale as a *parameter* rather than negotiating for all eleven, because **amendment A5 forbids serving a still-Japanese body inside `<html lang="en">`** — the same move §5.2 already made for `leptos_html_shell` at `0.99.0`. **`console.rs` is out, and not for size**: four of its seven components are RFC 161 placeholder screens (`"…は未実装です(RFC 161)。"`) that RFC 161 §9(b)/(c) — owner-approved 2026-10-30 — restores as RFC 131 slices, so their English copy would be written to be deleted; when it is converted they want **one shared not-implemented key**, not four bespoke sentences. **`clients.rs` is out**: 47 distinct literals, **40 new keys**, 565 lines — the largest copy review left in the programme, and it carries `aria-label="OIDC クライアント管理"`, a Japanese string a screen reader speaks and an eye never sees. **The programme's real shape, measured**: the ceiling table sums to **1,084 literals across 69 files**, but a parse for *Japanese* literals finds only **154 occurrences / 115 distinct / 81 genuinely new keys** left in the whole frontend, **113 of them in `pages/operator`** — so the Japanese half of this programme ends with these three screens, while the ~790 literals under `admin/`, `tenancy_console/` and `tenant_admin/` are a **different problem**: mostly *English* strings that need keys to become bilingual, with no slice plan yet. **Two stop-gates**: G1 is the 29-string table before any of it is written, and it must answer three copy questions rather than decide them silently — **three different Japanese phrasings of one fetch failure** on one screen family (`データを取得できませんでした。` twice, `テナント数を取得できませんでした。`, against the catalog's `FetchFailed`), the fact that **`"cesauth コンソール"` does not fit the composed `X — cesauth` shape** and would be visibly renamed by a refactor, and **four titles that disagree with their own screen's `<h1>`** (`安全性 — cesauth` against `安全性チェック`). G2 is live-HTTP evidence for all three routes in both locales plus no-header. **The task nothing else witnesses is T6**: a host test asserting each of the eleven title keys' `Ja` value is **byte-identical** to the literal its route passes today — without it, a mechanical refactor silently renames eight operator pages. **Two artefact errors caught before dispatch**, both the class this cut kept finding: the handoff first named `185-multilanguage-is-required.md` (the file is `185-multilanguage-is-required-and-the-csr-app-has-no-locale-at-all.md`) and said *three of twelve* screens where the grep says **five of thirteen** |
| **0.103.0 — SHIPPED 2026-11-15** | **minor** | **✅ RELEASED 2026-11-15, owner-authorized** — `0.103.0`, signed tag, CHANGELOG entry with the release's required security answer; full gate set captured green in `.git-exclude/release/0.103.0/` (host **1,717 / 0 / 4** across 12 lines, migration chain **39**, wasm32 backend check clean, clippy 0 errors, `cargo deny` all four sections ok, 197 routes with every coverage figure unchanged, drift-scan clean). Bundle CI-to-CI **901,475 → 903,428 B, +1,953 B**, 34% of budget. **F-3 of the Q4 security review closes; the verifier-scope gap this RFC uncovered opens as F-7** (chain verification does not cover the indexed columns the console displays — found by the test the handoff required as proof of the opposite). **✅ ROUND 3 ACCEPTED 2026-11-15 — the cut is complete and awaiting the owner's authorization for the version bump and the tag**, `.git-exclude/reviewed/187-actor-round3-review.md`. **They widened my own directive correctly and said so**: it named 13 comments found by `grep -c "/// Payload"`; they re-ran that command, confirmed it, then observed the anchored pattern is itself narrower than the question and checked the nine line-wrapped variants it cannot see — finding one real false field name that had survived since v0.37.0 (`RefreshRateLimited`'s doc claimed a `count` key; the code writes `window_secs`). Verified independently: **0 non-comment lines changed**, so the bundle-unchanged claim rests on evidence; `MfaDisabled`'s `reason` really is `actor:{id}`, `CsrfRngFailure`'s really is the fixed `"csp_nonce_failure"`, `SessionRevoked` really has one self-logout call site (its old "by the user or an admin" was false), and the three left alone really are accurate. **One variant fell between their two greps and I fixed it in place** — `SessionIndexDrift`, whose keys live in a `reason` JSON string rather than as payload fields, the same defect they fixed for both session-timeout kinds, and whose `actor: None` the comment never said. **Found by parsing the enum rather than grepping it: 79 variants, 28 with a payload claim — not 14, not 23 — of which 22 are now corrected, 4 verified accurate, 2 rowed** (`OperationPreviewed`/`OperationApplied`, which claim fields and are never emitted; RFC 123's declared-but-unemitted gate is their natural owner). **Third time in one cut that a matcher was narrower than its question** — my `head`-truncated pipe, their `ctx_ta.principal.id` key, an anchored `///` — and the lesson is not better greps: when the question is a *population*, parse the structure that defines it. Both enumerations are kept as scripts beside the reviews. **Release figures, each with its command**: host **1,717 / 0 / 4 across 12 lines** (0.102.0: 1,706), migration chain **39** (35), bundle CI-to-CI **901,475 → 903,428 B, +1,953 B** at 34% of budget with no version string in it. **A security answer is required** — the diff touches `crates/core/src/audit`, `migrations/` and `routes/{oidc,me,magic_link,admin}` — and goes in the entry. Previous round follows. **✅ ROUND 3 RETURNED 2026-11-15**, `.git-exclude/review-request/187-actor-round3-report.md`. All 13 of the review's named `/// Payload` comments rewritten to the real vocabulary (`subject`/`actor`/`reason` text/nowhere, never a bare field the `Event` struct does not have) — the `Deletion*` trio exactly to §4's breakdown, `Session{Created,Expired,Revoked,IdleTimeout}`, `Mfa{Verified,Enrolled}`, `CsrfRngFailure`, and all three `Invitation*` kinds. **Caught the review's own narrow-grep shape one level up before being told to**: `grep -n "Payload"` without the `///`-anchor found 9 more variants with the identical defect, just line-wrapped past the pattern the review used to count 14. Fixed 6 (`MfaFailed`, `MfaLockedOut`, `MfaRecoveryCodeUsed`, `MfaDisabled`, `SessionAbsoluteTimeout`, `MagicLinkDelivered`/`DeliveryFailed`) — one, `RefreshRateLimited`, was a genuine wrong field name (`count` claimed, the code writes `window_secs`), not only an imprecision. Verified 3 already accurate and left them (`IntrospectionRateLimited`, `TokenIntrospected`, `UserTenantAssigned`). Found 2 more of the unemitted-and-wrong-field shape (`OperationPreviewed`/`OperationApplied`, never written anywhere) and **rowed rather than fixed a third time without being asked**, naming them so they aren't mistaken for checked. Gates re-run with the documented five-crate command (not the whole-workspace one round 2 used): host **1,717 / 0 / 4 across 12 lines**, migrate-test **39**, route-contracts and drift-scan unchanged and clean. **Bundle not re-measured, on a checked basis**: every changed line this round is a `///` comment (`git diff` confirms no other line moved), so CI's existing **903,428 B (+1,953 B)** figure for this cut stands. Original round 2 review follows. **✅ ROUND 2 ACCEPTED 2026-11-15; round 3 is one documentation sweep, then the release**, `.git-exclude/reviewed/187-actor-round2-review.md`. All three must-fix findings closed correctly and T6 landed as ruled; re-running the call-site sweep gives **127 sites, 22 explicit** (11 + 11), the renamed keys and corrected `完全一致`/`exact match` values are in both locales, the new column renders end to end (`AdminAuditEntry` serializes `actor`, 6 headers against 6 cells), and CI is green on `a96c067` across all 14 workflows. **Round 3: the `EventKind` enum's `Payload:` doc comments, all thirteen of them.** The three corrected this round still name fields the payload does not have — the payload is the serialized `Event`, so `user_id` is `subject`, `scheduled_at` is text inside `reason`, and `request_id` reads as the payload's *actual* RFC 036 `cf-ray` field, a different value from the deletion request id. `grep -c "/// Payload"` → **14**, of which exactly **one** (`:290`) uses the honest form *"Payload (the `reason` field) includes…"*; the other thirteen describe the pre-v0.32.0 R2 NDJSON object that stopped existing when the payload became the `Event`. **F-1's lesson one level up: the fix went to the token the review named, not the class it belonged to.** **Two gate rows were not comparable to their baselines and are restated here so nobody re-measures.** (1) **Host tests**: the round-2 report ran `cargo test --workspace --all-features` (**1,785 / 17 lines**) and explained the 12→17 line change as doc-test grouping. The cause is the command: `contributing.md:39-54` specifies the five `-p` flags plus `--features cesauth-frontend/csr` and says it is what CI runs, and **`contributing.md:495-504` already records this exact failure as a 2026-11-03 ruling, symptom included**. Canonical command, measured here: **1,717 / 0 / 4 across 12 lines, +6 on 1,711** — the five `build_filter_desc` tests and the new `build_query` test. (2) **Bundle**: the report diffed raw bytes against a gzip figure and invented a missing `wasm-opt` to explain it. Round 1's own `bundle.log` records `du -b` raw wasm of **2,468,715 B** — the same ~2.47 MB — three lines above the 903,459 it labels *"gzip-at-default-level … matching every prior measurement"*. Same artifact, different units, method line in the file being compared against. `6f0d8d0` is also not a pre-round-2 baseline: nothing was committed until `a96c067`, so it has no RFC 187 code at all. **The comparable figure already existed in CI**, same workflow and environment both times: `0.102.0` (`5fa0ce0`) **901,475 B** → this cut (`a96c067`) **903,428 B**, **+1,953 B** for the whole of RFC 187, 34% of the 2,621,440 B budget, with `Cargo.toml` still at `0.102.0` so no version string is in it. Local and CI disagree (local gzip at `0.102.0` was 901,768 B), which is why they must not be mixed. **My own count was wrong twice, once in exactly the way I charged them with**: "four tracked documents cite `day-2-runbook`" was **seven** (`git grep -l` at `6f0d8d0`), from a `head`-truncated pipe — the third count I have gotten wrong in this programme from a matcher narrower than the question, which is F-1's own defect; and I wrote "the seven sites below" over a list of **eight**, which they applied in full. **Accepted as they argued**: `rfcs/done/` left alone as historical record (my call, not the owner's — `ROADMAP.md`'s own RFC 110 row is historical in the same way and should have been named in their list), and the drift-scan gate extension rowed rather than slipped in unreviewed. **ADR-010's new remedy sentence I reworded myself** rather than sending back: it proposed "D1 column-level ACLs", but D1 has no such thing, "D1" here is decision 1, and access control is prevention, not evidence — the remedy is the detection check, with the absent-key rule stated. Previous round follows. **✅ ROUND 2 RETURNED 2026-11-15**, `.git-exclude/review-request/187-actor-round2-report.md`. All three must-fix findings closed: **F-1** — `deletions.rs:280` (self-service cancel) now writes `request:{id} self-request`, `:386` (admin path) `request:{id} admin-triggered`, confirmed by grep that nothing else parses the old `cancelled_by:` text. **F-2** — the 3 non-negotiable `magic_link/request.rs` sites get explicit `actor: None`; the stated rule (`None` when system-initiated or identity not yet proven) applied with a justifying comment at the 7 named sites (`magic_link/verify.rs`, both `webauthn/{authenticate,register}.rs` `AuthFailed` pairs, both `me/auth.rs` timeouts, `me/totp/verify.rs`'s `MfaLockedOut`); `MfaVerified`/`MfaFailed` keep the default with a comment explaining why (identity already proven by the primary factor). **F-3** — the null/absent-key test renamed and now asserts `contains_key` + `is_null` separately; `migration_0021_does_not_backfill_existing_rows` rewritten against a genuine pre-0021 row via a new `apply_migrations_through(prefix)` helper in `common.rs`; the G2 test's "field-for-field" overclaim corrected to name the one field it checked. **T6 implemented**: `AuditViewerActorLabel`/`AuditViewerColActor` renamed to `*Subject*` (0.102.0's mislabelling), the freed names carry the new actor filter/column, both corrected to say "exact match" (the SQL was always `= ?N`, never substring) rather than fixing only one of the two keys; `subject_contains`/`actor_contains` renamed to `*_exact` across 7 files; new query parameter `performed_by` (not `actor_id`, not a reuse of `actor`) parsed in `routes/admin/console/audit.rs` and wired through the viewer's filter form, hidden export input, and results table (`crates/frontend/src/pages/operator/audit.rs`). **T6's two grown items**: the export form now carries `performed_by`, and `build_filter_desc` (extracted pure function in `audit_export.rs`, 5 new tests) names every applied dimension — this closes **F-1 of the Q4 security review**, marked closed in `security-review-2026-q4.md` with its fix description rewritten to match. **§5 item 6**: the three `EventKind` doc comments in `crates/backend/src/audit.rs` claiming payload fields `requested_by`/`executed_by`/`cancelled_by` that never existed are corrected to name `actor` as the real field. **§5 item 7**: the broken `docs/src/deployment/day-2-runbook.md` citation — the real file is `docs/src/deployment/runbook.md` — fixed at the 3 live-reference sites (`crates/backend/src/audit.rs:39`, `docs/src/expert/rfc-110-baseline.md`, `docs/src/expert/adr/017-audit-append-performance.md`). **A discrepancy with the review's own count, named rather than silently resolved**: the review said "four tracked documents"; my own grep found the citation in **six**, the other four being closed, shipped RFCs under `rfcs/done/` (`008-eliminate-otp-in-audit.md`, `014-audit-append-performance.md`, `110-safety-controls-alignment.md`, `110e-safety-controls-landing-section.md`). Left those four alone as historical record of what was true when each was written, rather than editing a closed RFC to match a later rename — a scoping call, not a correction of the review's figure, and flagged here for the owner to overrule if that is the wrong default. **Extending `drift-scan.sh`'s link-integrity gate to catch a `docs/`-path cited from a backtick span or Rust doc comment (not just a markdown `](...)` link) was not built this round** — the review offered it as a suggestion, not a scope item, and a new gate of that shape is its own design decision; rowed rather than slipped in unreviewed. **Document corrections**: `docs/src/expert/storage.md:60-61` and `crates/backend/src/audit.rs:6-9`'s identical false claim ("modifying any past row invalidates every subsequent `chain_hash`") corrected to name that the per-field columns (`subject`, `client_id`, `ip`, `user_agent`, `reason`, `actor`) are not inputs to the hash and a column-only tamper is invisible to chain verification; ADR-010 gets the explicit sentence plus `actor` added to its schema narrative and column list. The handoff's own §10 pair-(ii) prediction — that editing the `actor` column alone would **fail** verification — is struck through in place and replaced with what G2 actually found, with a pointer to the refuting test; its §2 "tamper-evient for free" line is narrowed to the payload copy specifically, since that is the part the claim is true for. **Gates reproduced**: host **1,785 / 0 / 4** across **17** `test result:` lines (summed programmatically over the full `cargo test --workspace --all-features` output, doc-tests included — 17 is this run's own count, not compared against round 1's 12, since this run groups doc-test sub-blocks differently and a line-count diff across runs of the same command is not a signal worth asserting); migrate-test **39** (unchanged — no new migration this round); route-contracts **197 routes, all seven coverage figures identical** to round 1; drift-scan clean, i18n ceiling **103/66/69** unchanged; `cargo check --workspace --all-features --tests` and the wasm32 CSR target both clean, same pre-existing warning set as round 1. **Bundle could not be compared to round 1's absolute figure in this environment** — this machine has no `wasm-opt` on `PATH`, and `wrangler deploy --dry-run`'s worker bundle measured **2,469,649 B wasm + 61,887 B shim.js** here, far above round 1's reported 892,760/10,699; re-measuring the pre-round-2 commit (`6f0d8d0`) in this same environment reproduced the same ~2.47 MB shape (2,466,559 B), so the gap is this environment's optimizer, not a code regression — the only honest comparison is same-environment-to-same-environment: **+3,090 B** (wasm only; shim.js unchanged), sha256 of both files recorded in the report. CI's `bundle-size.yml` remains the authority for the absolute figure. Original round 1 review follows. **✅ T2–T5, T7, T8, G2 returned 2026-11-15; round 2 required, no further stop-gate**, `.git-exclude/reviewed/187-actor-implementation-review.md`. **T6 was correctly withheld** — its own instruction made its copy a report-before-writing item, and the whole cut was held uncommitted behind it. **Every one of the 11 explicit sites is right**, checked against source; D1 is real (`actor` rides in the bytes `payload_hash` covers, not only the column) and `crates/core/src/audit/chain.rs` has no diff. Gates reproduced here independently: host **1,711 / 0 / 4** across 12 lines (+5), migrate-test **39** (+4, as the handoff predicted), route surface and all seven coverage figures identical, drift-scan clean with the i18n ceiling unmoved. **G2 refuted the handoff's §10 and that is the round's most valuable output**: verification hashes the *stored* payload (`verifier.rs:409`) and `compute_chain_hash` takes no per-field column, so a column-only edit is invisible — for `actor` and for the five columns that predate it. The test double was checked against the real adapter before the finding was accepted. **It also means `docs/src/expert/storage.md:60-61` states something false** (*"modifying any past row invalidates every subsequent `chain_hash`"*), as does `crates/backend/src/audit.rs:6-9`, while ADR-010 is correct but implicit; the verifier gap is rowed as its own RFC with the history question named (an absent payload key is no claim; only a present, different one is a mismatch). **Three must-fix findings, two of them mine and new.** (1) **T8 is incomplete**: the handoff's "three reason strings" was right — `deletions.rs:280` still writes `cancelled_by:{id}` on the self-service path, invisible to a grep keyed on the *admin* path's `ctx_ta.principal.id`. **A negative grep whose matcher was narrower than the question, for the third time in this programme.** (2) **The default writes an unverified identity as the actor**: enumerating all 127 sites with a balanced-paren parser (which reproduces G1's 127 and the 11 by a second method) found a shape neither G1 nor the report classified — not an argument shape, which is why both of us missed it, but *whether the identity in `subject` was proven at the moment of the write*. `magic_link/request.rs:245/267/277` pass a caller-supplied email from a public unauthenticated endpoint, so after T4 **anyone who can POST a magic-link request can write rows saying `victim@example.com` acted** — in the cut that is about to give that column a filter promising *who did it*. Eight more sites (failed WebAuthn/magic-link verification, idle/absolute timeouts, MFA lockout) go to the dev team with a rule rather than my classification, which is what G1 taught. (3) **Two tests assert less than their names claim** — one asserts the opposite of its own name and cannot distinguish null from absent; the other's "does not backfill" row never existed when 0021 ran. **T6 decided**: the key collision is my own 0.102.0 ruling (*"a rename is churn with no reader"*) and the reader arrived two cuts later, so the two mislabelled keys are renamed to `*Subject*` and the freed `*Actor*` names take the new copy; `"Performer"` keys with `"Actor"` values rejected; **the new label must not say "substring" because the SQL is `actor = ?N`**, and the existing `Subject (部分一致)` is corrected in the same cut so the screen does not imply two filters behave differently when they are the same query; `actor_exact`/`subject_exact` over `_contains`; query parameter **`performed_by`**, rejecting `actor_id` (two names differing by a suffix meaning opposite things) and rejecting reuse of `actor` (a bookmarked URL would silently answer a different question — D4's own reasoning). **T6's scope grows by two items**: the export form must carry the new filter, because *this exact bug already shipped on this exact screen* (RFC 131 §0 slice 2 — the date range was silently dropped on export); and the `AuditExported` row's `filter=` must name every applied filter, which closes F-1 of the Q4 security review in the same edit rather than adding a third unrecorded filter dimension to an audited export. **✅ G1 approved, 127 confirmed, T4's scope cut from 27 sites to 11**, `.git-exclude/reviewed/187-actor-g1-decision.md`. **The gate paid for itself twice.** (1) **My census was 125 and the real figure is 127** — my regex required `EventKind::` as a literal matchable second argument, so it could not see the multi-line calls, which is precisely where `sweep.rs:99`, `sweep.rs:287` and `session_index_audit.rs:231` live. Re-running my pattern today still gives 125, confirming the artifact. **Their subtraction is one short while their total is right**: `audit/tests.rs` has **6** matches, of which `:151` is a doc comment, so the exclusion set is 7 (5 literals + 2 doc comments) and `134 − 7 = 127`. (2) **16 of the 19 (c) sites already pass `subject: None`**, so the default yields `actor = None` correctly with **zero edits** — verified independently, **10 of them OIDC** plus pre-auth failures. Conflating (c) with *needs an edit* would have meant **8 unnecessary edits to already-correct sites, on an append-only log, in the cut whose named risk is writing a false actor.** **My sampling was low exactly as the handoff warned**: I estimated ~19 for (b)+(c), the real figure is **27**. **Six sites beyond the two I named, all confirmed against source** — including `SessionIndexDrift`, which passes the drifted user's id from the **cron** handler (`lib.rs:108`) and would have recorded that the user caused their own session drift, the same trap as `AnonymousExpired` and one I missed; and the **tenant-creation pair** (`tenant_create.rs:104` / `api_v1/tenants.rs:91`), one defect on two surfaces, which **T4 treats identically**. **A fourth shape surfaced that my three-way split did not anticipate**: `admin/legacy.rs:122` passes a **session id** as `subject` — a resource, not a principal. Classified (b) for T4's mechanical purpose and **the data shape left alone**, because D5 bars touching what `subject` means and redefining a column inside the change that adds one is the wrong order. Rowed. Original dispatch follows. `rfcs/handoffs/187-audit-actor/actor-column-handoff.md`. **The RFC's own biggest risk is resolved before dispatch rather than handed over as an unknown**: it said the hash-chain interaction *"could sink this"*. Measured — `compute_chain_hash` takes `previous_hash, payload_hash, seq, ts, kind, id` and no per-field column; `payload_hash` is SHA-256 of the serialized `Event`, which carries `subject`; and **verification rehashes the stored bytes, not a re-serialized struct** (`verifier.rs:409`), which is the fact that makes it safe — old rows are checked against their own payload, so a new field cannot invalidate them. **And `migrations/0008_audit_chain.sql:34-40` anticipated exactly this change**: the per-field columns *"duplicate top-level fields from the JSON payload … a future schema change adding a new field can update the payload JSON shape without altering the indexed columns."* They re-verify by gate rather than inherit it. **The one thing nothing would catch, so it is a stated decision**: `actor` must ride in the **payload**, not only the column — column alone makes it the single audit field an attacker could edit undetected, in a log this project spent 0.98.0 hardening. **`write_owned` gets a sibling, not a sixth positional argument** (125 call sites), defaulting `actor = subject` — with the trap named: that default is *wrong* for cron events, where `AnonymousExpired` would claim the user expired themselves. **G1 is the full 125-site classification, and my own sampling is explicitly not a substitute** — I classified the top twelve argument shapes covering ~110 and left singletons unenumerated, so the real count of sites needing explicit treatment is unknown to me. `rfcs/accepted/187-the-audit-log-cannot-say-who-did-it.md`. **Accepted; not dispatched — screen 2 is in flight and this project does not dispatch the next release while a cut is pending.** Acceptance resolves both of §6's items, recorded explicitly rather than inferred and both still reversible since nothing is built: the export column is **appended** (`…,reason,actor`) rather than placed in the readable order, because a positional change breaks a spreadsheet silently; and it sequences **after screen 2, before screens 3–5**. **Found deciding the owner's delegated question about one field with four names; the naming was the smaller half.** `AuditEventRow.subject` is the audit log's only principal column and `subject_contains` its only principal filter, and across **125** `write_owned` sites it carries two meanings: ~97 pass the acting principal, and the rest pass **the affected user while the actor is someone else**. `AnonymousExpired` is cron-emitted with no human actor. **`DeletionExecuted` records the deleted user while the acting admin's id sits on the line above**, passed to `execute_deletion`, and survives only as free text in `reason` — `"admin-triggered by:{id}"`. **So "which admin deleted this user?" is unanswerable from the audit UI**, on the most destructive operation in the product, one release after a cut devoted entirely to audit-chain integrity: 0.98.0 hardened *that the record is intact* and this is *what the record says*. Proposes a nullable `actor` column distinct from `subject`, `actor_contains`, and an export column — **no backfill**, because a row cannot gain an actor that was never recorded and inventing one would be fabricating audit evidence. **The hash-chain interaction is the risk that could sink it** and the first task is to prove or refute it, where a refutation is the more valuable outcome |
| ~~needs the owner's decision~~ **DECIDED 2026-11-12, delegated** | — | **The three open decisions, ruled on with evidence**: `.git-exclude/reviewed/three-decisions-2026-11-12.md`. **(1) The audit field's user-facing word is "Subject", not "Actor"** — and my two earlier instincts were both wrong. The screen-1 handoff reasoned the export CSV was canonical; tracing writers then suggested `subject` was the actor and the CSV the misnomer. Measurement says neither: the column means *who this event concerns*, so **"Actor" asserts agency that is false** for every cron-emitted and admin-on-behalf kind, and a label that can mislead is worse than a neutral one. The type and CSV are right; the label and the query parameter are wrong. **(2) Two locales, `Ja` and `En`, and the closed enum stays closed** — recorded in ADR-013 beside the original decision. The deciding argument is robustness, not cost: **a closed enum makes a half-translated locale impossible to ship**, since adding a variant is a build error until all 215 keys are filled, and every half-localised surface this project has found came from a path the compiler was not checking. ADR-013 Q1's `/me/preferences` override stays deferred **but now has its trigger written down**, because *"an observable need"* was never defined and that is how a deferral hardens into a policy — the exact mistake RFC 185 §2 traced across nine documents. **(3) Cache the `browser-tests` dependencies; do not narrow them.** The tempting answer — *no pixel tests, so fonts are irrelevant* — **is wrong**: every `toHaveScreenshot` in our specs is inside a comment explaining why the project rejected pixel baselines, but `mobile-layout.spec.ts` asserts **layout geometry on a Japanese UI**, and stripping `fonts-ipafont-gothic` would leave it measuring fallback boxes — a gate quietly testing the wrong page, which is worse than one that fails loudly. So the fonts stay and the **network** dependency goes. First step is a measurement I cannot take locally: which of the nine packages `ubuntu-latest` already ships |
| **in 0.101.0's record** | — | **A bundle delta is not what this project has been reporting, and the version string alone moves it by hundreds of bytes.** Found 2026-11-12 preparing the 0.101.0 cut, when the artifact came out **829 B smaller** on a release whose only compiled-input change was `0.100.0` → `0.101.0`. Run down rather than waved at: the build **is** deterministic (two consecutive builds byte-identical), `cf34d37`'s tree rebuilt in an isolated worktree reproduces 0.100.0's recorded figure **exactly, sha included**, and `git diff cf34d37 -- crates/` is empty. **The decisive test**: `cf34d37`'s tree with *only* the version string changed builds a wasm **byte-identical** to 0.101.0's, sha `4d1a50c22917c598`. So seven same-length characters move the gzipped artifact by **829 B**. **The 0.96.0 row put this effect at +16 B** — it is two orders of magnitude larger. **Consequence**: a delta below roughly a kilobyte cannot be attributed to a release's code, and tag messages here have been attributing deltas of exactly that size. The control is cheap and now known — rebuild the previous tag's tree with the new version string and diff against *that*. Worth folding into `docs/src/expert/contributing.md` beside the release checklist, and worth re-reading past bundle claims against |
| **after 0.101.0** | patch | **The dev team ran a non-canonical test command, and half of that is my handoff's fault.** The round-2 report gave host tests as **1,723/0/4 across 17 lines** against F3's 1,711/12 and explained it as F3 *"measured a different way"* — a correct diagnosis whose consequence was missed. Measured here: the canonical command gives **1,711/12, identical to F3** (so the cut moved nothing, as it had to), while `cargo test --workspace` gives 1,723/17 — **not a superset.** It adds `cesauth_migrate`, `cesauth_migrate_test`, `end_to_end` and `migration_chain` while silently dropping everything behind `--features cesauth-frontend/csr`, including `error_message_follows_the_locale_argument`, **the test the previous cut had just added** (canonical: 1 hit, workspace: 0). A bigger number covering less surface. **Reconciling by re-measuring the baseline with the substituted command is what hid it** — both figures became internally consistent and the gap stayed invisible. **My half**: §10 of the handoff said *"the full set from §10 of the screen-1 handoff, unchanged"*, and a cross-reference to a command is an invitation to substitute one. **Already fixed**: `rfcs/handoffs/TEMPLATE.md` now carries the literal canonical command with this episode as its reason. The row remains for the other half — their own §9.3 lesson (*"state the exact invocation, not just the numbers"*) was right and aimed at the wrong target, and it is worth a line in `contributing.md` so it reaches every cycle |
| **in 0.101.0** | — | **The i18n gate's strongest claim was false, and I wrote it into a signed tag.** 0.99.0's CHANGELOG and tag message both say the gate *"bounds the **Japanese** debt exactly, in any string literal, in all six directories."* **It does not.** Found 2026-11-12 by the dev team while widening the matcher: `admin/frame.rs:219`, `tenancy_console/frame.rs:171` and `tenant_admin/frame.rs:213` each render `<a href="#main" class="skip-link">メインコンテンツへスキップ</a>` inside a raw-string HTML template, and clause (a) scores **0** on all three — the quotes in `href="#main"` and `class="skip-link"` break `"[^"]*CJK[^"]*"`. Three rendered Japanese strings on three server frames, and **a skip link is an accessibility affordance**, so this is not a cosmetic miss. Corrected in `CHANGELOG.md` with the counter-examples; the tag message is immutable and stays wrong, which is the cost of having claimed *exactly* about a matcher I had not probed against raw strings. **Closed in 0.101.0** as required change B — a CJK alternative in the HTML-mode clause, since the ASCII-letter floor means the existing HTML clause cannot see Japanese |
| **SCHEDULED, architect owns the timing — owner's directive 2026-11-12** | — | **crates.io publication is not required now and is not deferred either.** The owner: *"it is not necessarily required now. However, it should be **controlled in our schedule**. It will have to be published when it should be."* **So it is a scheduled item I own the timing of and the owner authorizes**, recorded in `docs/src/expert/contributing.md` §Scheduled, not deferred. **Why that wording matters rather than being ceremony**: this project has watched the other shape fail twice — ADR-013's i18n-3 deferral hardened into cited policy once *"if/when demand surfaces"* stopped being quoted, and Q1's *"defer until there's an observable need"* went years with nobody defining the need. **Five criteria with no owner and no review point is the same shape.** The fix is a trigger that fires on its own: **the invariant `publish = false` on all seven ⟺ the *"may change between minor versions"* sentence stands** (`README.md:158`, `CHANGELOG.md:10`). Remove the sentence while unpublished and the project promises API stability it declines to ship; flip `publish` while the sentence stands and it ships a library it says may break every minor. **Proposed as a `drift-scan.sh` check** (next row) so the tree forces the decision instead of recall. Status against the five criteria as of 2026-11-12 follows. **crates.io: status against the five criteria that already existed**, `docs/src/expert/contributing.md` §Publishing to crates.io, dated note 2026-11-12. **One criterion is now satisfied, one is gating, one is cheap-at-the-time, one needed its figures updated.** (1) *A consumer that is not this repository* — **gating and unmet**: every `cesauth-core` caller is in-workspace, and `README.md:158` / `CHANGELOG.md:10` both still carry the *"may change between minor versions"* sentence the criterion turns on. (2) *A name that does not mislead* — unmet but cheap, a `description` and a docs.rs landing page at publish time. (3) *A rename is mechanical but not invisible* — **the section's "six dependent `Cargo.toml` entries" is stale**: re-measured at 0.100.0 it is **12** entries, **1,400** `cesauth_core::` occurrences across **313** files and **24** book pages, so *"cheap, but not invisible"* understates it. (4) first real version would be **0.100.x**. (5) *Publishing hands the version rubric to Cargo* — **already satisfied, by accident**: a caret on a `0.x` crate makes `0.x` the compatibility unit, so a breaking change must bump the minor, and **RFC 181 already made minor the default** — the project's rubric now coincides with what Cargo would impose, which was not true when the criterion was written. **Nothing changes today**: `publish = false` on all seven, no name reserved, rename unscheduled |
| ~~0.101.0~~ **shipped 2026-11-12** | **minor** | **✅ SHIPPED — tag `0.101.0` on `8644be5`, authorized by the owner, signed and `verified: true` on both the commit and the tag object. CI green at both levels on the first attempt: 14/14 release workflows and 15/15 check runs — `browser-tests` passed cleanly, so the runner-DNS trouble cleared on its own as the diagnosis predicted.** **✅ ROUND 2 REVIEWED 2026-11-12, ACCEPTED, no round 3, `20a4ef9`.** Review: `.git-exclude/reviewed/185-gate-widening-review.md`. Changes A and B both landed. **1,013 counted literals against the old rule's 210**, 70 ceiling entries, 68 files hit, 0 violations, 0 stale; host tests **1,711/0/4 across 12 lines — unchanged**, as a release touching one shell script must leave them; route-contracts every figure identical. **Change B found debt neither of us predicted, and it lands on me twice**: `pages/operator/audit_chain.rs` holds **nine** hardcoded Japanese strings in raw-string HTML — `r##"<span class=\"badge\">検証未実行</span>"##` and eight more status badges — invisible to clause (a) because `class="badge"`'s quotes break the match. That is the chain-status screen I reviewed at 0.97.0 and extended at 0.98.0, and my slice-2 review counted *"47 Japanese literals"* in it with the very matcher that could not see these. **They have been rendering unconverted since 0.97.0 shipped.** Verified: the file's clause (a) count is 41, the new total is 55 = 50 cjk + 5 en, and running their own embedded `i18n_count_literals` on it returns exactly `50 5`. **Their `<code>` judgement is the part worth keeping**: stripping it would have fixed a false positive *and silently reversed round 1's class-6 decision*, and they declined it for that reason. **G1 reviewed, design approved, two required changes before T2**, `.git-exclude/reviewed/185-gate-widening-g1-decision.md`. **Their matcher is better than the one I would have specified**: a two-mode lexer discriminating a Leptos `view!` quoted text child from a server-side raw-string HTML fragment, which **kills the Rust-generics false positive structurally** — `-> Result<` is never quoted, so requiring quotes in NORMAL mode makes it unmatchable with no exclusion list to rot. Verified: 0 of 912 hits contain a `<` at all. **150 of the 912 are the shape that was wholly invisible before** (a quoted node sharing its line with its tags — F-A's class, `"Seq"`'s class), which is the cut's whole justification. **My probe's 799 was the wrong number and their 912 is right**: I reconciled it rather than make them do it, and my probe had two defects — it excluded text containing a quote character, and it applied a CSS-class exclusion inside HTML mode, where it was dropping `>active<`, `>caution<`, `>danger<`, `>deleted<`, `>suspended<`, real operator-facing status labels. Their rule is the one to keep: *a class attribute's value lives inside a tag's own angle brackets, never between one tag's `>` and the next tag's `<`*. **Both judgement calls decided their way** — role words as badges are counted (and `read_only` shown to an operator is itself a confusion defect), and lowercase-hyphen code-shaped IDs are counted (any lowercase-shape exclusion is refuted by measurement, not just argument). **Two required changes, each closing a named false negative**: text nodes **do** cross source lines — they flagged the assumption rather than claiming it proven, and a scan found five counter-examples immediately, including class 6's own example — and clause (a) misses CJK inside a raw-string HTML template (next row). **RFC 185 §5.2 round 2 — make the gate's zero mean something**, `rfcs/handoffs/185-multilanguage-is-required/gate-widening-handoff.md`. **Sequenced before screens 2–5 deliberately**: the gate certifies files at `0` that still hold hardcoded natural language — screen 1 demonstrated it, `<th scope="col">"Seq"</th>` on a file the gate scored `cjk 0 + en 0` — and four more screens were about to be converted against that false certification. **Measured before dispatch, so the cut is not scoped blind**: a candidate widening that reads a text node as `>text<` on one line finds **799** hits against the current gate's 210, and **~622 of them are in `admin/`, `tenancy_console/` and `tenant_admin/`, which the gate reports as 0** — which also puts the first number on review finding F-B (48 of 55 server-template files make zero `lookup()` calls). **The matcher is deliberately NOT specified in the handoff.** I specified the first one without validating it and shipped the blind spot this cut exists to close; the probe is handed over as a starting point *with its defects named* — it reads Rust generics as HTML (`-> Result<` matches as a text node), which is the hard part — and the final rule comes back through a report-and-stop before any ceiling is written. **Converts nothing**: the deliverable is a matcher, a hit list and ceilings. **The tension is stated in the handoff rather than left to be rediscovered as an objection**: widening exposes debt in directories whose conversion is not scheduled, and the answer is that a ceiling *caps* what it exposes, where today those directories can accumulate English prose with zero signal. **✅ RETURNED 2026-11-12** — both required changes landed, T2–T5 followed in the same round (no further stop-gate, per the decision): change A (text nodes assembled across every line an HTML-template string spans, not just one) found and fixed three NEW false-positive classes while doing it — `<script>`, `<style>` and `<pre>` bodies read as English prose once joined, all three stripped before matching, `<code>` alone deliberately left alone since it is class 6's already-counted debt; change B (a CJK alternative in HTML mode) found, beyond the three frame files named at G1, **nine hardcoded Japanese strings in `pages/operator/audit_chain.rs`** — new debt, not predicted. Hit list is now **1,013** (817 H, 12 HJ, 150 N2, 34 N1), ceiling table rebaselined to 68 rows (`.git-exclude/review-request/185-gate-widening-evidence/final-ceiling-table.tsv`), the drift-scan.sh-embedded matcher cross-checked byte-identical against the standalone prototype on all 104 scanned files. G2 and the three re-driven ceiling pairs (over/under/unlisted) all pass against the wired gate. Gates against F3 unchanged except the i18n section itself; one apparent host-test discrepancy (1,723 vs F3's stated 1,711) traced to F3's own baseline commit (`cf34d37`, checked directly via an isolated worktree) giving 1,723 under this round's exact `cargo test --workspace` invocation — a baseline-measurement difference, not a regression. `git diff --name-only` shows `scripts/drift-scan.sh` only, per D1. Full report: `.git-exclude/review-request/185-gate-widening-resubmission.md` |
| ~~needs the owner's authorization~~ **WITHDRAWN 2026-11-12, and NOT acted on** | — | **RFC 186 — crates.io publication. `rfcs/archive/186-crates-io-publication.md`. The owner accepted it; I did not act on it, because the premise was false.** `docs/src/expert/contributing.md` §Publishing to crates.io **already decided this**, 2026-09-10 and amended by an owner ruling 2026-10-30: *"The seven workspace crates are deliberately **not** published and **not** reserved. That is a decision, not an oversight."* **My central claim is refuted by that section's own costing** — I argued a stub closes a first-come risk; it says a placeholder *"buys a weaker claim than a real published crate … an unused name whose holder does not respond can be reassigned. Treat reservation as brand assurance, not as a security control"*, and that the real protection is publishing for real when there is a reason to. **And it would have reserved a name the project may abandon**: the 2026-10-30 ruling says `cesauth-core` may be renamed to `cesauth`. **I quoted the pointer and did not follow it** — the `Cargo.toml` comment I reproduced ends *"See docs/src/expert/contributing.md."* The real answer to the 2026-11-12 re-ask is a dated status note in that section (next row). Original RFC text follows for the record.  Owner, 2026-11-12: *"it may be better for us to consider publishment on crates.io when reasonable."* **Measured**: `cesauth` is registered (0.0.0, 2026-09-10, 14 downloads — the owner's own prior decision, and the discipline is already written into every member `Cargo.toml`), and **all six member names are available**. **crates.io has no namespace reservation** — owning `cesauth` confers nothing over `cesauth-core`, the registry is flat and first-come, and a name taken by someone else cannot be reclaimed. **So name availability is the only element of this question with a first-come property; everything about publishing can wait indefinitely at no cost.** Already satisfied: inter-member deps are `{ version = "0", path = … }`, the publishable form, so no path-only dep blocks anything; workspace metadata carries license/repository/authors; `publish = false` is explicit on all seven with a comment requiring a deliberate per-crate flip. **Not satisfied, which is why real publication is not proposed**: `cesauth-core`'s public API has never been read from outside; `route-contracts.md`'s audit-kind column is wrong in 15 of 42 places and is the sort of doc a published crate's readers rely on; the 0.x breaking-change contract needs stating for strangers rather than only in a CHANGELOG preamble; and `cargo publish --dry-run` has **never been run**, so "we could publish" is a belief. **Explicitly not tied to 1.0**, which stays undeclared and the owner's alone. **The §5.1 reservation is irreversible and outward-facing, so it waits for authorization** — and §7 records that declining it is a legitimate trade whose cost is the possibility of losing `cesauth-core` |
| **needs the owner's decision** | patch | **A release gate cannot pass while a third-party Ubuntu mirror is unreachable, and it re-fetches OS font packages on every single run.** Found 2026-11-12 cutting 0.100.0: `browser-tests` failed **three times — 15:08, 15:32 and 16:34 UTC, in the same step with the same packages each time** — `Install Chromium (Playwright's pinned revision)`, which runs `npx playwright install --with-deps chromium` (`browser-tests.yml:80`), and whose `--with-deps` phase does an `apt-get install` of nine font/xfont packages from `security.ubuntu.com`. All three ended `E: Unable to fetch some archives … Temporary failure resolving 'security.ubuntu.com'` → `Installation process exited with code: 100`. **Re-running was stopped after the third**: three identical failures across 90 minutes is not a flake clearing on its own, and further attempts spend CI without new information. **It also cannot be reproduced or cleared locally** — the browser suite needs the CSR bundle, and `trunk` does not build on this machine (its own row above), so this gate is observable only in CI. **No test ran**: the next step's `cat /tmp/wrangler-dev.log` reports *"No such file or directory"*, so the Worker never started and nothing in the job reached this project's code. **Not caused by the cut** — the same job, same workflow, same runner image, concluded `success` on the previous commit `f70339f` at 11:05Z, about four hours earlier. **So a release of this project can be blocked by the availability of a mirror nobody here controls, on every run, with no caching.** Durable fixes, each needing its own measurement: cache the apt payload; install only the fonts the assertions actually need (the axe/contrast checks are the plausible consumers, and that is an assumption to test, not to act on); or drop `--with-deps` and establish whether the pinned Chromium runs on `ubuntu-latest` as shipped. **Deliberately NOT done as part of the 0.100.0 cut**: changing a release gate's command so that a red cut turns green is the thing `rfcs/handoffs/TEMPLATE.md` §12 forbids in those words, whatever the cause, and the fact that this particular cause is external does not make the lever safe to pull mid-cut. **The owner's call is whether 0.100.0 waits for the mirror or whether the gate is reworked first** |
| **THE NEXT CUT — DISPATCHED 2026-11-11, sequence-keyed** | **minor** | **RFC 185 §5.3 screen 1 — the audit viewer becomes the first surface in the project that negotiates its locale per request**, `rfcs/handoffs/185-multilanguage-is-required/slice3-screen1-audit-viewer-handoff.md`. **Number assigned at the cut** (RFC 181 §7.1) — the sequence reads **0.99.0 → 0.100.0**, and the owner **confirmed it 2026-11-12**: *"Correct."* **1.0 remains undeclared, unscoped and undated, and is theirs alone** — confirming the mechanical successor is not a statement about it. **Level: minor, earned** — something is newly possible, and `mounted_locale()` gets its first caller since it was written. **Scope: one screen.** `pages/operator/audit.rs`'s 24 Japanese literals, the route's `<title>`, both of its `lang` attributes, and conditionally `audit_page`'s 545 lines. **The keys already exist**: 19 `AuditViewer*` entries are written in both locales for this exact screen and the server template still calls 18 of them, so **10 of the 24 literals are byte-identical to an existing key's `Locale::Ja` value** — the conversion is mostly a re-pointing, and a parallel key set would make `no_two_keys_share_text_within_a_locale` fail. **Found while scoping, and it is not a localisation problem**: the CSR rewrite silently changed three operator-facing labels. `時刻 (UTC)` became **`時刻`** — a timestamp column with the unit dropped, against RFC 111's own UTC presentation policy; `Reason` became **`詳細`** and `Event` became **`イベント`**, while the export CSV the operator downloads from that very screen still writes `seq,timestamp,kind,subject,client,reason` (`audit_export.rs:95`). Two columns renamed away from the file's own headers, in one commit, with no record. All three revert to the template's wording, each on its own evidence. **Carries review finding F-C as a hard requirement**: the flip is **two** `lang` edits, because `:190`'s `<main lang="ja">` would otherwise override `<html lang>` for the whole subtree and the document would claim English while every word was still announced as Japanese — **and no build-time signal exists for getting that wrong**. **Two report-and-stops**: the new `Locale::En` strings are operator-facing copy on a security surface and come to review before they are written; and `audit_page`'s deletion happens **only if** measured parity holds — *a parity claim about this exact screen was accepted once and was false, and I signed a tag on it*. **Explicitly out**: the actor/subject vocabulary (next row), the other four screens, the other 26 titles, the other 14 `lang` attributes, `components/`. ✅ **RETURNED 2026-11-11** — G1 cleared first (decision: `FetchUnauthorized`/`FetchFailed`/`FetchLoading` screen-neutral, `OperatorConsoleBackLink` with the Ja expansion refused, `AuditViewerChainLink` as proposed), then T1–T6 landed: 11 exact matches + the 3 D2 reversions + the 2 D3 actor labels re-pointed, the 5 new keys wired (both completeness mechanisms), `resolve_locale`/`mounted_locale`/`<main lang>` all wired (D4's two-edit trap avoided, confirmed by grep), the title composed from the catalog, ceiling 24→0 with both halves of the fires/does-not-fire pair driven for real. **Exercised, not just reviewed, for the server half**: a live `wrangler dev --local` request with `Accept-Language: en` returned `<html lang="en">` and the English title; `ja` and no-header both returned the Japanese form — the first real evidence in this programme that negotiation actually works end to end at the HTTP layer, not just unit-tested. **T7 did NOT land**: G2's own parity measurement found a real gap — `AuditViewerColSeq` is reachable from the old template but not from the converted screen, which still hardcodes `"Seq"` — and the handoff's own instruction for a failed parity check ("report the gap and stop, do not fix it by adding scope") was followed literally. `crates/frontend/src/admin/audit.rs` (545 lines) and its `pub use` are untouched pending a decision on the gap. Gates: host 1,722→1,723 (+1); route surface unchanged; i18n ceiling 16→15 files hit, as predicted. Report: `.git-exclude/review-request/185-slice3-screen1-audit-viewer-report.md`. **✅ ROUND 2 RETURNED 2026-11-11** — all three items landed: `AuditViewerColSeq` wired as the fourth D2 entry (`"Seq"` → `"seq"`, value unchanged, only the screen's own hardcoded literal moved to the key); G2 re-measured and reads **18 of 18** `AuditViewer*` keys reachable; the §4 evidence re-run and landed as a real redirected log (`wrangler dev --local` + three `curl -v` invocations, bearer token redacted, request headers visible) rather than a quoted transcript. **T7 then proceeded**: `crates/frontend/src/admin/audit.rs` (545 lines) deleted, its `pub mod`/`pub use` dropped from `admin.rs`, and every doc-comment reference to the deleted path re-pointed at commit `2ea2758` rather than left dangling. Gates: host 1,723→1,711 (**−12**, exactly the deleted file's own test module, nothing else); route surface and warnings (8 csr-frontend / 4 default-frontend / 1 core / 7 backend-wasm32) all unchanged; i18n ceiling now scans 104 files (one fewer — the deleted file itself), still 15 hit. Report: same path, §"round 2" |
| **needs the owner's decision** | — | **One field has four names, and "users not to be confused or misunderstand" is the stated standard it fails.** Found 2026-11-11 scoping §5.3 screen 1. The core type calls it **`subject`** (`AuditQuery::subject_contains`, `admin/types.rs:522` — there is **no `actor` field anywhere in `AuditQuery`**); the **export CSV header** calls it `subject`; the **URL/form parameter and input id** call it `actor` / `audit-actor`; the **old template** labelled it `Actor (部分一致)` and its column `Actor`; the **current CSR screen** labels both `実行者`. An operator filters on *actor*, reads a column headed *実行者*, and opens a file whose column is *subject* — three words for the thing they just searched for. **Not resolvable inside a localisation cut**: aligning the names touches a route contract (the query parameter) and a downloaded file format (the CSV header), either of which is a caller-visible change, and choosing *which* name is right is operator-facing vocabulary rather than a refactor. **Scoped out of the next cut by name**, which wraps the existing wording in a key and changes no vocabulary. Needs a decision on the term before any of the three is moved |
| after screen 1 | patch | **The catalog has three back-link keys and three different registers.** Found 2026-11-11 answering §5.3 screen 1's G1, where a proposed new back-link key cited one of them as precedent. `SessionsBackLink` is `← セキュリティ センターへ戻る` (arrow, destination, へ戻る); `SecurityBackLink` is `トップへ戻る` (no arrow); `ErrorPageBackLink` is `サインインに戻る` (no arrow, に戻る not へ戻る). **Three keys, three constructions, one concept** — so there is no register for a fourth key to conform to, which is why G1's proposed expansion of `← コンソール` was refused rather than accepted on consistency grounds. Catalog-wide question, not any one screen's: pick the construction, write it down where a new key's author will see it, and bring the three into line. **210 keys** total, so this is the cheap end of a vocabulary audit and a good place to start one |
| after screen 1 | patch | **The audit viewer's permission error tells the wrong user to do the wrong thing.** `pages/operator/audit.rs:80` renders `権限がありません。再度サインインしてください。` — "you do not have permission; please sign in again" — which **conflates 401 and 403**: an operator with a valid session and an insufficient role is told to re-authenticate, and doing so will return them to the same refusal. The same string is hardcoded in `operator/clients.rs` and `operator/audit_chain.rs`, so it is three screens, and §5.3 screen 1 **wraps it faithfully rather than fixing it** (the English must say what the Japanese says, and changing both at once inside a localisation cut is how a wording change gets smuggled past review). Needs the two cases separated — which first needs checking what those three screens' fetch paths actually distinguish, since a view that cannot tell 401 from 403 cannot word them differently. Bears directly on *"for users not to be confused or misunderstand"* |
| ~~0.100.0~~ **shipped 2026-11-12** | **minor** | **✅ SHIPPED — tag `0.100.0` on `cf34d37`, authorized by the owner, signed and `verified: true` on both the commit and the tag object. CI green at both levels: 14/14 release workflows and 15/15 check runs — `browser-tests` on the fourth attempt, for a reason outside this repository (next-but-one row), with the workflow deliberately unmodified.** **✅ ROUND 2 REVIEWED 2026-11-11, ACCEPTED, no round 3, `c42d7a1`. Parity closed at 18 of 18, T7 landed, the 545-line template deleted.** Round 2 review: `.git-exclude/reviewed/185-slice3-screen1-round2-review.md`. **`exercised` earned**: the `curl -v` log landed with a live per-request CSP nonce, the full real header set, curl's own progress bytes and request headers on the `>` lines — the things a typed transcript would not carry — all three cases `200 OK`, token redacted with no leak. **The deletion is evidenced, not asserted**: host tests fall by exactly **12**, the deleted module's own test count, which in a statically-typed language is the check — anything outside that file depending on `audit_page` would have failed to compile, not passed quietly. **That reasoning is now the standing clearance for slices 3–6**: zero callers, a test delta equal to the deleted file's own test count, and no route-surface movement; a delta *larger* than that means something else depended on it and the deletion is unsafe. **Their reference sweep missed one** — `core/src/i18n/mod.rs:436` cited the deleted path, a reference **round 1 itself added**, so a sweep scoped to inherited references could not see it; fixed by me rather than spent on a round 3, and the general form is that *a sweep must cover the references your own change introduced*. **And my own `:17, :20, :87, :105` citation was a snapshot, not a quota** — round 1 rewrote 105 lines of that file and moved both the numbers and the count; re-grepping instead of satisfying my four was right. Gates: host **1,711/0/4** across 12 lines (+1 new test, −12 deleted module); route-contracts exit 0 with every figure identical; route surface 197 pairs, 0 added, 0 removed; drift-scan clean, **104 scanned, 15 hit**; warnings unchanged 8/1. **`0.100.0` is the first version where lexical and semantic ordering diverge, and it was checked rather than assumed**: `drift-scan.sh:937` uses `LC_ALL=C sort -V` (plain `sort` would name the wrong previous release), the backstop compares with `(( ))` arithmetic, and reconciliation matches by set membership — confirmed live, the backstop reads *"0.100.0 is a minor over 0.99.0"*. Bundle **900,733 B** = 890,033 wasm + 10,700 shim.js, sha256 `5c0c42c4b466080c` / `76726e4881e824b8`, **+924 B** over 0.99.0, measured after the bump from a cleaned `bundled/`. **RFC 185 §5.3 screen 1 REVIEWED 2026-11-11, T1–T6 accepted, `2ea2758`; round 2 required and T7 still blocked.** Review: `.git-exclude/reviewed/185-slice3-screen1-review.md`. **The audit viewer negotiates**: `resolve_locale` on the route, `mounted_locale()` called for the first time since it was written, `<main lang>` following `<html lang>` — the trap that had no build-time signal, avoided — all 24 literals at the catalog, ceiling 24→0 with both fires/does-not-fire halves driven, host **1,723/0/4**, every route-contracts figure identical. **They stopped at G2 and were right to.** Parity read **17 of 18**: `AuditViewerColSeq` is reachable from the old template and not from the converted screen, which still hardcodes `"Seq"`. **The gap is my bar's fault, not theirs** — G2 asked that every template `MessageKey` be *reachable*, a proxy for *does the screen serve the user what the template did in both locales*, and that key resolves to `"seq"` in **both** locales, so the proxy failed where the property holds. **Not relaxed after a measurement failed it**: the header routes through the key, and `"Seq"` → `"seq"` is authorized as a **fourth D2 entry** on the same evidence as the other three — the export CSV's own header row is lowercase `seq` (`audit_export.rs:95`). Round 2 is three items: wire the key, re-run G2 to 18 of 18, and **land the one log that is missing** (next row). Then T7 deletes the 545 lines |
| after screen 1 | — | **Standing evidence policy, changed 2026-11-11: the HTTP response is `exercised`; the mounted DOM is not.** I had been writing *"browser-side anything is `observed` or `unknown`, never `exercised`"* into every handoff on the grounds that `trunk` will not install here. **Too broad, and screen 1 demonstrated it**: the Leptos shell is server-rendered, so `<html lang>`, `<title>`, the CSP header, status codes, redirects and every response header are reachable over real HTTP through the real handler with **no WASM bundle and no browser** — `wrangler dev --local` plus `curl` is enough. Only what needs the bundle to mount stays out of reach, which is the CSR component's own rendered strings. **With the evidence rule attached**: screen 1's live `curl` transcript was quoted in the report body while the evidence directory held eight logs and not that one, and §10's own rule is that a transcribed summary is not evidence — the rule exists because **review cannot tell a real transcript from a typed one**, which is how a tag came to be signed on slice 1's false parity claim. So the term is held at `observed` until the redirected log lands. Fold the new line into `rfcs/handoffs/TEMPLATE.md` §11 so every future dispatch inherits it rather than re-deriving it |
| after screen 1 | patch | **`backend::i18n::locale_str` duplicates `core::i18n::Locale::bcp47()` byte for byte** — two exhaustive `match`es over the same two variants, each with its own tests. Found at screen 1 review. Nothing is broken: both are exhaustive, so §5.5's new variant is a compile error in both. `locale_str` should delegate to `bcp47()`. **Recorded mainly because my own handoff's F6 told the implementer *"use `locale_str`; do not write a second mapping"* while a second mapping already existed** — the fourth time a dispatch of mine has described a state the tree did not hold, and the memory rule for it exists already |
| ~~0.98.0~~ **shipped 2026-11-11** | **minor, earned** | **RFC 184 — a `ReadOnly` admin can erase the audit chain's tamper alarm, and nothing records that they did. ACCEPTED 2026-11-11; DISPATCHED 2026-11-11**, `rfcs/handoffs/184-readonly-can-erase-the-tamper-alarm/alarm-stickiness-handoff.md`. **SCOPE: this RFC and nothing else**, for the owner to review and authorize; provisional until tagged (RFC 181 §7.1). **Level: minor, earned** — it adds an acknowledgement route. **Gate deltas**: route surface **196 → 197, 1 added**; a new `route-contracts.md` row or E1 says so; E4 **+1**; E6's mutating rows **+1** with a CSRF claim; host tests up; backstop reads **minor**. **Known risks**: the witness step is first and may contradict the RFC — the finding is `reviewed`, not `exercised`, and a non-reproduction is the most valuable possible outcome; stickiness may require a **port** change (`AuditChainCheckpointStore`), which is a surface contract and must be reported as one with the double checked against the real adapter; and a cron that can no longer record a *new* mismatch because an old one is sticky would be worse than the defect being fixed, so the handoff makes that an explicit report-and-stop. **Rationale for taking it alone**: P1 integrity-of-evidence, clean failure attribution, and RFC 185's ordering constraint is "before slice 3", which this does not touch. `rfcs/accepted/184-readonly-can-erase-the-tamper-alarm.md`. The owner asked me to decide whether `POST …/audit/chain/verify` should write an audit record. **Yes — and that is the smallest of three findings.** The route's own doc justifies gating on `ViewConsole` because *"a full re-walk is a non-destructive read operation"*; **the code writes.** `verify_chain_full` calls `write_last_result` **unconditionally** into a single slot whose own port doc says it exists so *"the admin UI surfaces the alarm"*, and then, when the new walk is internally consistent, **advances the checkpoint to the new head**. So: cron detects tampering and shows `⛔ tamper detected at seq=N`; someone presses **Verify chain now**; if the chain has since been rewritten *consistently* — exactly what the cross-check exists to catch — the alarm is overwritten with `valid=true` and the baseline `chain_hash` is replaced. **One press, no confirmation, no record.** And `policy.rs:34` makes `ViewConsole` true for **every** role including `Role::ReadOnly`, so the role whose name promises it cannot change anything can do it, while `ManageAdminTokens` is `Super`-only. Meanwhile **merely viewing a console page writes `AdminConsoleViewed`**. Proposed: make a detected mismatch **sticky** until explicitly acknowledged; **refuse to re-baseline** over an unacknowledged alarm; audit both the trigger and the acknowledgement; fix the route's doc. **The permission change is the owner's call and I recommend against it as the first move** — raising it without stickiness still leaves a one-click erase for whoever holds the higher role. **Not remotely exploitable** (needs an authenticated admin session and a CSRF pair) and **the audit rows themselves are never altered** — what is lost is the detection record and the baseline. Evidence term **`reviewed`, not `exercised`**: the implementing cycle must drive it before fixing it, so the fix has a witness. Severity read as **P1 for integrity-of-evidence**, for the owner to confirm. ✅ **RETURNED 2026-11-11** — §2 reproduced fully over real HTTP against a fresh local D1+KV (`wrangler dev --local --test-scheduled`, the real `__scheduled` cron entry point, two freshly-minted `read_only`/`security` tokens, not synthesized rows): tamper → cron detects (`⛔ seq=4`) → restore-to-original → `ReadOnly` presses verify-now → **payload identical to the tamper-detected one, byte for byte, `last_run_at` unmoved** — the alarm survived, the checkpoint did not advance. Fix: one new field, `AuditVerificationResult.acknowledged` (`#[serde(default)]`, so a pre-release KV blob reads as unacknowledged, never as cleared), gating logic in one new shared `persist_result` helper used by both `verify_chain` and `verify_chain_full` — not pushed into the port, both adapters checked (neither needed a change) — plus `POST .../audit/chain/acknowledge` (`AdminAction::AcknowledgeTamperAlarm`, `VerifyBucketSafety`'s exact tier, confirmed `403` for `ReadOnly` live) and both routes now audit (`admin_audit_chain_verified` makes `route-contracts.md:101`'s long-wrong claim true; `admin_audit_chain_alarm_acknowledged` is new). **Cron path changed too, reported as the gate asked**: §3.1 says "any later run," and the worried-about regression — cron going silent on a *new* mismatch because an old one is unacknowledged — does not happen, since the refusal only fires on invalid→valid, not invalid→invalid (two new tests cover it). Confirmed after acknowledgement a further verify-now press by any role advances the checkpoint normally. **Not done**: UI section added (acknowledgement form, same CSRF shape as verify-now) but its actual DOM rendering could not be visually confirmed — no Claude-in-Chrome connection in this environment — disclosed in the report rather than skipped quietly. Gates: host tests 1,710→1,718 (+8, csr-inclusive command — the right one, confirmed by reconciling against the handoff's own stated baseline after an initial wrong-command mismatch); route surface 196→197 (+1); E4 219 (+1); E6 95 (+1 CSRF claim); bundle +1,443 B, all wasm, pre-version-bump at 0.97.0. Report: `.git-exclude/review-request/184-alarm-stickiness-report.md`. **✅ SHIPPED 2026-11-11 — tag `0.98.0` on `884f92c`, authorized by the owner, signed and `verified: true` on both the commit and the tag object. CI 14/14 green. Final gates: host 1,721/0/4 across 12 `test result:` lines (+11); route surface 197 pairs, 1 added, 0 removed; E4 219; E6 95; bundle 899,620 B measured after the bump, +1,819 B.** |
| in 0.98.0 | **patch-shaped, shipping inside a minor** | **The refusal is itself evidence, and it is silent — found at round 1's review 2026-11-11.** `persist_result` returns `prior_result` when it refuses, and `verify_now` builds its audit detail from that return value, so the **computed** full-walk verdict — which `walk_and_verify` has already produced — is discarded. Round 1's own witness shows it: `valid=false first_mismatch_seq=Some(4) rows_walked=1` recorded for a **full re-walk of a six-row chain**, i.e. the previous *incremental* run's numbers attributed to this press. **Three consequences**: the record is self-inconsistent (a full walk cannot walk 1 row); **"the walk found the tamper again" and "the walk found it clean and the write was refused" produce byte-identical audit details**; and that second case is **the fingerprint of a wholesale rewrite** — a standing alarm at seq N plus a fresh full walk that verifies clean — computed and thrown away, so nothing in the append-only log ever says the chain had been made to look clean. **The cron path loses the same thing with no actor to carry it**: after a rewrite the nightly run computes `valid:true` forever, the refusal holds the alarm, and `lib.rs`'s ops write stores only `chain_result.is_ok()`, not the verdict. Round 1 is accepted and correct — the alarm is unerasable, witnessed — but RFC 184 §3.4 asked for the trigger's **outcome**, and this is inside that requirement rather than new scope. `rfcs/handoffs/184-readonly-can-erase-the-tamper-alarm/refusal-is-evidence-handoff.md`, dispatched 2026-11-11. ✅ **RETURNED 2026-11-11** — did both shapes the handoff leaned toward, not one: `verify_chain`/`verify_chain_full` now return `VerificationOutcome { stored, refused_clean_walk }` so `verify_now`'s audit detail can say `refused_clean_walk=true fresh_valid=… fresh_rows_walked=… fresh_chain_length=…` instead of silently repeating the stored alarm's numbers (confirmed live: the same chain, same restore-to-clean trick, now produces a visibly different audit row than the cron-detection row one step earlier); and `AuditVerificationResult` gained `clean_walk_refused_at` (`#[serde(default)]`), stamped by `persist_result` on every refusal with the alarm's own `valid`/`first_mismatch_seq` left untouched (a struct-update spread off the stored alarm, not a field anyone has to remember to preserve) — this is what gives the **cron** path, which has no actor, a durable trace at all; confirmed live by reading the KV record directly and by cron's own refused re-walk advancing the stamp with no operator involved, plus a new `console_error!` in `audit_chain_cron.rs` for real-time visibility. The "other case" (a repeated tamper finding) is confirmed NOT recorded as a refusal, live and by test. **Did not** touch `AuditChainStatus`/`read_status`/the frontend — report-and-stop, left for the architect, same as RFC 184 §5.5's permission question. Gates: host tests 1,718→1,721 (+3); no route/CSRF change (none of E3–E7 moved); bundle +533 B over round 1's own figure, still pre-version-bump. Report: `.git-exclude/review-request/184-alarm-stickiness-report.md` §8 |
| after 0.98.0 | patch | **`route-contracts.md`'s Role column cannot express the boundary RFC 184 just created.** `:101` (`POST …/audit/chain/verify`, callable by **every** role including `ReadOnly`) and `:102` (`POST …/audit/chain/acknowledge`, which `ReadOnly` **cannot** call) both read **"System admin"**. The column that should carry the permission boundary records the same value for a route everyone can call and one the weakest role cannot. **Same file and same class as the audit-kind column's 15-of-42 row**: a documented column whose claims nothing checks — and a gate for this one would have to read `policy.rs`'s matrix, which is a cheap, mechanical comparison. Pair the two cycles |
| after 0.98.0 | patch | **Acknowledging a tamper alarm records no reason.** `AdminAuditChainAlarmAcknowledged` carries the acknowledged run's `run_at` and `first_mismatch_seq` — but not a word about *why* a human decided a detected hash-chain mismatch had been dealt with, which is the most consequential assertion anyone makes in this subsystem. **Not a defect**: my own handoff never asked for one, and the implementation matched what was asked. An addition — a required free-text justification on the acknowledge form, carried into the audit detail — and worth doing while the subsystem is fresh |
| after 0.98.0 | patch | **Two additions to the chain-status screen, paired on purpose.** (1) **`clean_walk_refused_at` has no console reader.** RFC 184 round 2 stamps it durably and logs it at error level, and the operator path also writes it into the append-only audit log — but `AuditChainStatus`/`read_status` and the component are untouched, because the round-2 handoff's own report-and-stop boundary was *"changing what the UI reads as the alarm"* and the implementer correctly stopped there. A refused clean walk is **the wholesale-rewrite signature**, and the console is its natural reader. (2) **Acknowledgement records no reason** — a human asserting a detected hash-chain mismatch has been dealt with, with no justification captured; my own handoff never asked for one. **Paired because both are additions to the same screen**, which cannot be rendered locally while `trunk` is uninstallable and the browser extension is unconnected — one pass buys one verification attempt instead of two |
| needs the owner's decision | — | **New evidence on a decision you just made: the policy table already treats "verify" as more than viewing — for the *other* subsystem.** Found 2026-11-11 while writing RFC 184's handoff, after the RFC was accepted. `policy.rs:20-31`'s matrix gives **`VerifyBucketSafety` to `Security | Operations | Super`, not `ReadOnly`** — so a safety-bucket verification is already gated above viewing, while the audit-chain verification, structurally the same act with a destructive side effect (RFC 184 §2), is open to every role. RFC 184 §5.5 recommended leaving `ViewConsole` on the chain-verify route and the owner accepted that; **I am not re-opening it unilaterally**, and RFC 184 §3.1/§3.2 make the button safe regardless of who presses it. But the inconsistency is now on the record rather than in my head: once stickiness lands, is `ViewConsole` still the right gate for triggering a full re-walk, given the project's own precedent one row above it in the same table? Cheap either way; the answer only changes a match arm and its doc row |
| after RFC 131 §0 slices 1–2 | minor | **RFC 166 §3 census** — re-scope at dispatch: it was written to count caller-less core services and frontend views, and has since collected the two caller-less `tenant_detail::{suspend,restore}` routes (**a registered route no caller invokes** — neither E4 nor E5 can see that shape), the dead `tenant_admin/invitations.rs` module, `admin::safety_page` and `tokens.rs`'s `list_page`/`created_page` family, and a core doc comment claiming a service hands a report to a view nothing calls. Four shapes, not one. **Distinct from RFC 171 §3 Q1 and not to be merged with it** — this row asks whether a definition has a caller; that one asks whether a matched variant has a producer Re-keyed from `after 0.93.0` 2026-11-07, RFC 181 §7; level is minor by default unless a patch argument is made at dispatch |
| after RFC 131 §0 slices 1–2 | minor | **RFC 163** — the duplicate-route test's needle, plus a non-zero-count assertion Re-keyed from `after 0.93.0` 2026-11-07, RFC 181 §7; level is minor by default unless a patch argument is made at dispatch |
| after RFC 131 §0 slices 1–2 | minor | **Kani trial on RFC 183's own two obligations, and `verification/`'s fate — one decision, not two.** RFC 183 shipped "prefer Kani" as *reasoning*, not a result: the install was refused by the implementer's sandbox policy, so nothing comparative was measured. This row either confirms it or kills it. **Scope is fixed by the owner's own instruction, 2026-11-10** — *"Too wide range will cost insanely. It should start from minimal and be optimized every time"* — so this row may not grow: **the same two obligations** (`offset + 3 < 20`, `bin_code < 2^31`) on the same five lines, via `#[kani::proof]` + `kani::any()` — ordinary Rust, no second copy, so **no drift check and no manual-re-run discipline**, which is the entire cost RFC 183 rejected Verus for. **The open question to answer with a number, not a prediction**: whether the harness must factor the truncation step into its own `#[cfg(kani)]`-gated fn to keep the model checker out of `hmac::Hmac<Sha1>`'s internals — RFC 183 §4 Q3 flagged this and had no measured state-space cost. If it must, that is new code in `crates/core`, which RFC 183 §2 barred for the pilot and which this row must weigh openly. **Either outcome deletes `verification/` and `drift-scan.sh`'s 85-line RFC 183 section**: Kani replaces them, or mechanised proof is rejected for this class and they have no owner — the RFC stays as the record either way. **Carries review finding A** (the gate cannot notice a deleted `ensures`, because it compares only the marked region) — bundled here deliberately rather than shipped as a two-line hardening of a file we may delete; `0.96.0` therefore ships that hole knowingly, severity low. **Also carries Q4**, still unanswered: does `verus!{}`/`vstd` compile for `wasm32-unknown-unknown` under the *normal* toolchain — moot if Kani wins, decisive if anyone ever revisits in-production annotation. Level minor by default unless a patch argument is made at dispatch |
| after RFC 131 §0 slices 1–2 | minor | **RFC 131 §0 slices 3–6** — safety, alerts, cost, config Re-keyed from `0.94.0` 2026-11-07, RFC 181 §7 |
| **0.111.0 — DISPATCHED 2026-12-08** | patch | **`Cargo deny` is red: four findings. Three clear with one `cargo update`; RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512) does not — and production never compiled it (wasm32 selects `serial`, witnessed) while host tests did.** Pin host builds to `serial`, gate the emitted cfg, date the ignore. Scope: `.git-exclude/reviewed/0.111.0-scope.md`. |
| **0.111.0 — DISPATCHED 2026-12-08** | patch | **Ed25519 — the algorithm that signs every token — has no known-answer test, while TOTP has RFC 6238 App. B and PKCE has RFC 7636 App. B.** The signer's eleven tests are all round-trip, which passes even when the arithmetic is uniformly wrong. Add RFC 8032 §7.1 vectors, asserting exact signature bytes. Scope §3. |
| **0.111.0 — DISPATCHED 2026-12-08, with the CHANGELOG split** | patch | **Re-measured by block: 69 history blocks (256,389 B) plus a 129,615 B prose release log at lines 313-2448 that no earlier plan of mine had counted — 80% of the file is duplicated history.** Archive both, condense 67 live rows to ≤400 B, fix six rows that schedule shipped work, gate the row and the file. Scope §4b. |
| **0.111.0 or first cut with room** | patch | **F-4 re-derived: the route-contract table's Audit-kind column has 19 wrong cells, not 15, and the mapping must be read from each handler — a fuzzy match guessed 2 of 3 sampled rows wrong.** Method, counts (62 doc tokens vs 80 variants) and the gate design: `.git-exclude/reviewed/f4-re-derived-the-doc-is-19-cells-wrong-and-guessing-is-the-wrong-method.md`. Also: the column is single-valued where handlers write success **and** failure kinds. |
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


- ✅ **v0.81.1 — RFC 125 (+ condition C1), RFC 127, RFC 126. Shipped
  2026-09-03, one patch release.** Originally planned as three releases
  (0.81.1/0.81.2/0.81.3); reconciled to one because no intermediate commit
  ever set `Cargo.toml` to 0.81.1 or 0.81.2 — retro-tagging would have
  contradicted the project's own "workspace version is the single source of
  truth" invariant. The CHANGELOG entry is sectioned per RFC so the
  boundaries remain legible even though they no longer correspond to
  separate tags.

  **RFC 125 — release-gate integrity restoration.** Repairs the CI gates
  broken by the RFC 114 crate rename: four of nine workflows had been
  failing at invocation or enforcing a rule the tree never satisfied, so the
  "full host suite green" gate every assurance RFC below names as its step
  boundary was not actually running. Adds `cesauth-frontend` (280 tests) to
  the gate set — it had no CI coverage since the rename, making the real
  host suite 1,233 tests rather than the 953 previously reported. Owner
  decision recorded in RFC 125 §13 Q1: `fmt.yml` is dropped and
  hand-alignment is house style; RFC 029's conclusion is amended accordingly.
  Condition C1 (documenting the 23 routes the repaired contract gate found
  undocumented) closed before this release cut. **Blocks:** RFC 117 and the
  rest of the assurance track — now unblocked.

  **RFC 127 — CSR bundle buildability.** The Leptos CSR browser bundle could
  not be built — `cargo check -p cesauth-frontend --features csr --target
  wasm32-unknown-unknown` failed with 79 errors — and no CI gate covered it.
  Not dead code: `leptos_html_shell` is called from `/me/security`,
  `/me/security/sessions`, the TOTP verify/disable gates, invitations and
  deletion requests, with **no server-rendered fallback**, so a deploy from
  this tree served those screens an empty root div. Fixed: the missing
  `wasm-bindgen` dependency, 26 `<Route path="…"/>` calls migrated to
  `path!()`, and Trunk now actually passing `--features csr`. New blocking
  gate `csr-bundle-check.yml`. **Not fixed by this release:** `trunk build
  --release` still fails at `wasm-opt`, and the artifact names Trunk emits
  do not match what the backend expects — RFC 127's acceptance criterion 3
  was formally not met. **RFC 130 (v0.81.2, below) closed this criterion.**

  **RFC 126 — documentation rename sweep + drift-scan rule.** 56 stale
  `crates/worker` / `cesauth-ui` references across 19 non-ADR files fixed,
  including a deployment guide that documented a build path no longer in
  existence. `drift-scan.sh` gains a crate-name rule with a path-exclusion
  mechanism (ADRs and archived changelogs excluded as historical records).
  **Known gap, deliberate:** the exclusion also covers `crates/` itself,
  hiding 25 stale doc-comments in Rust source pending a follow-up RFC. D5
  (adding `ROADMAP.md` to the scan paths) is not included — it would
  surface the then-unresolved Management-GUI scope contradiction and ship
  a knowingly red gate. **Ungated 2026-09-09:** the owner ruled the operator
  console first-class and the contradictory line is gone, so D5 can now land
  green. Scheduled with the console programme.

- ✅ **v0.81.2 — RFC 130 (+ condition C1-130). Shipped 2026-09-05.** Closes
  RFC 127's acceptance criterion 3 (open since v0.81.1): the Leptos CSR
  bundle can now actually be built and deployed, not merely compiled.
  `trunk build --release` was failing at `wasm-opt` (rustc 1.98 emits
  bulk-memory wasm by default; Trunk's pinned Binaryen rejects it and
  exposes no way to pass the enabling flags — measured first against the
  newest available Binaryen release, which fails identically, before
  building the fix), and the artifact names Trunk emits never matched what
  `crates/backend/src/routes/leptos_shell.rs` hardcodes. Both fixed:
  `make build-frontend` disables Trunk's optimize step and runs `wasm-opt`
  itself with the required flags (Binaryen fetched directly from the
  upstream release, **checksum-verified per platform before extraction** —
  condition C1-130, closed same release), and `--filehash false` plus
  corrected constants make the names match. New blocking gate
  `trunk-release-build.yml`. Toolchain pinned for the first time
  (`rust-toolchain.toml`, 1.98.1, measured against the full gate set before
  pinning — not asserted); every CI workflow reconciled to it. First
  recorded bundle measurements in `BUNDLE_SIZE_BUDGET.md`:
  879,980 B → 750,151 B (`-Oz`) → 262,744 B gzipped. **Still not
  delivered:** confirmation that the bundle actually mounts in a browser —
  every check here is build-time; RFC 131's harness adoption closes that.

- ✅ **v0.81.3 — RFC 128 (+ conditions C1-128, C2-128). Shipped
  2026-09-08.** `docs/src/deployment/observability.md` told operators that
  audit events are R2 objects with R2 query patterns and R2-lifecycle-managed
  cost. They have been D1 `audit_events` rows with a SHA-256 hash chain since
  v0.32.0 (ADR-010) — roughly 49 versions. Rewritten against source: the real
  14-column shape, the real query surfaces (console filters — `kind`/`subject`
  substring, `event` exact, silent-drop on invalid `from`/`to` — export,
  chain status/verify, `wrangler d1 execute`), and the real cost mechanism
  (`audit_retention_cron`'s two operator env vars, not an R2 lifecycle rule;
  cesauth's Worker makes no R2 API calls at all — the `ASSETS` binding is
  vestigial, and the frontend bundle is served by Workers Static Assets, a
  different product). New `drift-scan.sh` rules catch the two core stale
  claims should they reappear. Documentation only — no route, schema, or code
  changed. Two review-caught corrections landed before this shipped: the
  first rewrite introduced five new inaccuracies (wrong R2 service named,
  inverted filter-exactness claims, missing export caveats, a masked-IP note
  on the wrong column), and a second pass then found the `admin_*`
  enumeration undercounted (five listed, ten real) and a mislabeled
  reason-string example. **Recorded for v0.82.0:** `ip` and `user_agent` are
  now documented as always NULL — the builder methods that would populate
  them have zero callers — because populating them is a real product
  decision (an unmasked IP in an audit row), not a documentation fix.

- ✅ **v0.82.0 — RFC 134 (+ condition C1-134), RFC 132 (+ conditions
  C1-132, C2-132), RFC 131 R2a. Shipped 2026-09-10.** Every release since
  v0.79.6 (2026-07-07 — eight tags) shipped a Worker whose router panicked
  on construction, on every request, before any handler ran: three route
  patterns put a `.json` suffix on a parameter segment, `matchit` rejected
  the pattern, and `worker` turned the rejection into a Rust panic instead
  of a recoverable error. Found by RFC 131 R5's M1 baseline check on its
  third attempt — the first time in 120 shipped RFCs anything booted the
  runtime and issued a request. **RFC 134** reshapes the three patterns
  (`.../:tid/detail.json` and siblings — the one route-string change this
  project has made outside a minor-version contract, justified because
  none of the three ever served a request), pins `worker` to the version
  a new runtime smoke gate passed on (`=0.8.3`), and adds that gate:
  `scripts/runtime-smoke-check.sh` boots `wrangler dev` and asserts
  content and headers (never status alone) on six requests, blocking in
  CI, no Cloudflare credentials needed. **Condition C1-134** closed a
  second, independent defect the fix surfaced: `leptos_shell.rs` always
  requested its JS/wasm bundle at `/assets/...`, but built output landed
  at `dist/`'s root, so every asset 404'd and Leptos never mounted, on
  every client-rendered surface. Built output now nests under
  `dist/assets/`, and the smoke gate parses every asset URL out of the
  served HTML rather than checking a hardcoded list. **RFC 132**
  establishes cesauth's first working rendering policy — mode derived
  per surface (Q1-Q4: can the user route around a failure, is it
  pre-auth, does it need client interactivity, is it machine-facing) —
  after the prior *stated* policy ("server-side rendering only") was
  silently abandoned by the Leptos CSR migration with no replacement
  written. All 188 routes now declare a `Rendering` value, and a
  `server`-declared route's handler is asserted (by resolving to its
  actual defining function, not a name match — catches re-exports) to
  never call the Leptos shell. Three conformance gaps remain, named and
  exempted rather than hidden: `/`, `/login`, and
  `/me/security/totp/verify` — the last on the only path a no-JS TOTP
  user has to complete sign-in, so RFC 131 R3 must fix it alongside
  `/login`, not separately. **RFC 131 R2a** imports the mockup's
  mechanism-free presentation foundation (`view_models`, `icons`, 17
  i18n-free primitives; ~1,489 LOC) as dormant modules inside
  `crates/frontend/src/` — a merge, not a new crate — pinned at the
  mockup's `df3d9d0` (v0.14.0). **Minor**, not patch: 134 and 132 are
  each fixes on their own, but R2a's new module surface and the new
  blocking smoke gate are added capability. **Not claimed:** that the
  app mounts in a browser (nothing has run JavaScript; RFC 131 R5 owns
  that) or that it works on Cloudflare (observed under Miniflare only).
  RFC 131 itself stays in `accepted/` — R2a shipped, R2b/R3/R4/R5b–e have
  not.

- ✅ **v0.83.0 — RFC 135, RFC 136 (+ conditions C1-136, C2-136), RFC 129
  (+ condition C1-129), RFC 131 R5b–e (+ condition C1-R5). Shipped
  2026-09-13.** **The application could not run.** Every client-rendered
  surface served a blank page: the browser refused to compile the WASM
  bundle, because a `script-src` carrying only a nonce authorises the
  bootstrap *script* and not the *module* it instantiates, and cesauth's
  CSP had never granted `'wasm-unsafe-eval'`. Ten `curl` assertions rated
  that healthy — assets 200, CSP header present, no panic — because curl
  does not execute WebAssembly. **RFC 135** adds the directive to the
  Leptos shell's own CSP and nowhere else (scope follows by construction:
  only routes calling `leptos_html_shell` receive it, and RFC 132's E3
  asserts no `server` route does), amends ADR-007 with the distinction
  between `'wasm-unsafe-eval'` and the still-barred `'unsafe-eval'`, and
  mounts into `#root` via `mount_to(...).forget()` — the shell had claimed
  `#root` since it was written while `mount_to_body` appended to `<body>`.
  Found by RFC 131 R5's M2 probe, the first time anything opened cesauth in
  a browser. **RFC 136:** the deployed crate's 159 tests did not compile —
  36 errors, all ordinary API drift — behind an exclusion whose stated
  reason ("requires the wasm32 target and worker-build toolchain") covered
  two of them; no test in either excluded crate is wasm-only. Both crates
  now run in CI, doc-tests and integration targets included, which also
  restored `cesauth-frontend`'s 4-test acceptance harness. Its C1/C2
  conditions repaired the RFC 008 audit-secret invariant, which had
  **never once executed** since v0.50.2: it searched two directories above
  the repository root, and its fixed eight-line scan window read past each
  `audit::write` call into the next statement. It now holds across 413
  files, and proves its own scanner every run. **RFC 129** closed
  drift-scan's `crates/` blind spot — the gate could not see the largest
  directory in the repository — and added `ROADMAP.md` to the scan.
  **RFC 131 R5b–e** is **the first browser-level verification in this
  project's history**: 20 Playwright tests asserting the layer curl cannot
  reach (WASM instantiation, Leptos mount, thrown errors, axe WCAG A/AA,
  duplicate ids, tab order, 375 px layout, and that no workbench-only
  markup from the mockup reaches served output). Three of the mockup's
  seven specs did not survive contact and were dropped or replaced rather
  than adapted into something vacuous. C1-R5 installed Trunk in the two CI
  jobs that invoked it without it — so RFC 134's deploy-path gate and
  RFC 135's runtime smoke gate had never been able to start — and pinned
  it, `worker-build`'s floating-version failure having already cost a
  release. **Minor**, because R5 is added capability; 135, 136, 129 and
  C1-R5 are fixes. **Not claimed:** that the frontend works (one rendered
  page, one engine, unauthenticated, no interaction beyond Tab), that it is
  styled (no stylesheet exists in the tree, so axe's zero violations say
  nothing about contrast, focus-visible or target size — RFC 131 R3), that
  it works on Cloudflare (**nobody has deployed this tree**), or that
  RFC 134's and RFC 135's CI gates have run — C1-R5 makes their first
  execution possible and it has not happened. `mdbook build docs` is in no
  workflow at all (RFC 138), and the browser suite is non-blocking until
  0.84.0. **RFC 137 is open:** `/token` authenticates no client and binds
  no authorization code to the client it was issued to, both mandated by
  RFC 6749 §4.1.3; PKCE is the only binding left, and it ships next
  release. RFC 131 stays in `accepted/` — R2b/R3/R4 remain.

- ✅ **v0.83.1 — RFC 137 (+ condition C1-137), RFC 138 (+ condition
  C1-138). Shipped 2026-09-15.** **`/token` authenticated no client.** A
  confidential client's secret was never checked, and codes and refresh
  families were bound to their client by PKCE alone. **RFC 137:** both
  grants now authenticate a confidential client before consuming anything;
  a client with no stored secret is public only if registered public; a
  wrong-client redemption consumes the code and is refused, and a
  wrong-client refresh revokes the family. C1-137 closed three standards
  gaps: one authentication method per request, no body `client_id` needed
  under Basic, and `WWW-Authenticate` on `invalid_client`. **RFC 138:** CI
  runs `mdbook build` with `create-missing = false`; wrangler is pinned at
  4.131.2 and called only as `node_modules/.bin/wrangler`, which fails
  loudly without `npm ci` (C1-138 found `npx wrangler` silently falls back
  to a cached or latest copy); tool-installing Actions are pinned;
  drift-scan reads workflows; clippy covers all six crates. **Patch** —
  both are fixes. **Not claimed:** that refresh tokens are safe (they never
  expire — RFC 139, open by the owner's choice), that the registered
  authentication method is enforced (a public client is accepted whatever
  secret it presents), that every rejected authentication is audited, that
  the new or changed CI gates have run in CI (the workflow YAML is
  unvalidated), that every tool is pinned, that the operations docs call
  the pinned wrangler, or that it works on Cloudflare (Miniflare only;
  nobody has deployed this tree).

- ✅ **v0.84.0 — RFC 139 (+ condition C1-139), RFC 140, RFC 131 R5f.
  Shipped 2026-09-22.** **Refresh tokens never expired and login
  challenges outlived their expiry.** **RFC 139:** a refresh family now
  ends at the earlier of an absolute cap (`REFRESH_TOKEN_TTL_SECS`) and a
  new idle window (`REFRESH_TOKEN_IDLE_TIMEOUT_SECS`, 14 days, `0`
  disables), enforced by the store at rotation, revoking and recording
  which deadline ended it; no deadline is stored, so lowering a lifetime
  takes effect immediately; the unsigned expiry has left the token, and
  introspection reports the family's real deadline instead of the
  presenter's number. C1-139 corrected six documents that said an invalid
  pair stops the worker starting — it does not: the deployment succeeds and
  every request that loads configuration then fails with 500. **RFC 140:**
  both challenge stores treat an entry at or past `expires_at` as absent
  against a caller-supplied clock, an expired take deletes, and the
  Durable Object alarm no longer swallows a failed delete. **RFC 131 R5f:**
  the browser suite's one-release non-blocking window is closed in the
  workflow and the documented gate set. **Minor** — RFC 139's idle window
  is a new control; 140 and R5f are fixes. **Not claimed:** that any CI
  gate is enforced (`main` has no branch protection at all, so no check is
  required, including the browser suite), that the new or changed gates
  have run in CI, that the Durable Object's read-time expiry check is
  live-verified, that WebAuthn challenge expiry is tested, that expired
  families are swept or audited distinctly, or that it works on Cloudflare
  — **nobody has deployed this tree**. Refresh tokens issued before this
  release no longer decode.

- ✅ **v0.84.1 — RFC 117 (+ condition C1-117). Shipped 2026-09-22.**
  **Minting a token before its checks is now a compile error.** The
  authorization-code exchange became a typestate pipeline: the client
  authenticates, the code is consumed, it is bound to that client, the
  redirect URI is matched, PKCE verifies — and only then does the value a
  token is minted from exist. Skipping a step, minting early, consuming a
  code before authenticating (C1-117), building the mint input by hand, or
  using it twice all fail to compile rather than failing a test. With it
  came the first property-based tests for PKCE and for the challenge
  store's contract, and a contract clause saying an expired-but-never-taken
  entry still occupies its handle. **Patch** — no wire change, nothing
  added, nothing fixed; every response is what 0.84.0 returned and no
  existing test was edited. **Not claimed:** that the refresh path is
  protected (RFC 118), that one-time use is newly guaranteed (the store
  already guaranteed it; the Durable Object is not host-testable), that the
  types prove the client authenticated against its true stored record, that
  any CI gate is enforced (`main` still has no branch protection), or that
  it works on Cloudflare — **nobody has deployed this tree**.

- ✅ **v0.92.5 — RFC 171 §3 Q1's check (E7): a method's caller-matched `PortError` set must be a subset of what its production adapter can return, asserted on every push. Before this a handler could branch on an error nothing produced and every gate stayed green — which is how six operator messages, three API status codes and an invitation acceptance were lost. 156 methods = 8 resolved + 31 DEFECT + 117 no_caller, the 31 split into 5 `written` and 26 `chokepoint` and exempted by name, so a *new* written defect fails the build. Also the first byte-driven CHANGELOG archive split, which left four minor series against the rule that says five. Shipped 2026-11-04.**
- ✅ **v0.92.4 — RFC 175: disabling an admin token reported success without checking whether the `UPDATE` matched a row, and wrote `AdminTokenDisabled` into the hash-chained audit log for an action that did not happen. Found by RFC 171's producer census on its first use, in a trait that RFC never examined — which is the census earning its cost. Severity corrected during review from P1 to P2: the route is bearer-header-only with no console affordance, so no operator could reach it by clicking. Shipped 2026-11-04.**
- ✅ **v0.92.3 — RFC 174(b): the log-level apply action is gone, and so are the two modules that existed only to serve it. The action wrote to an undeclared KV namespace, nothing would have read the value, and it then wrote an audit row saying the level was applied — but probing it first showed the console renders no such control at all and the route answered 400 before reaching either, so the architect's own P1 became a P2 and the RFC carries the correction. Deleting it left `core::admin::preview` and `frontend::admin::preview` wholly caller-less, and an architect instruction to keep part of the cluster was reversed when its stated future consumer turned out never to have used it: 682 lines and 19 tests deleted, recoverable from a named commit. Routes 194 → 192; the bundle falls below 890 KB for the first time. Shipped 2026-11-03.**
- ✅ **v0.92.2 — RFC 170 both halves + RFC 173: CI can drive a credentialed flow for the first time, which closed RFC 147's deletion sweep at `exercised` and restored RFC 152 half A's admin-cookie witness — and on its very first rehearsal found that `session_index_audit` had never read a row since 2026-05-06, because it bound an `i64` into D1 as a BigInt, and that its error path returned `Ok`, so the operator-facing cron status recorded a successful driftless pass every day for six months. Zero drift is also what a working detector reports, so there was nothing to notice. Nor had any cron pass ever been recorded at all: `record_cron_pass` named a KV binding this project does not declare. Shipped 2026-11-03.**
- ✅ **v0.92.1 — RFC 172 (P0) + RFC 152 half D stage 1 and 1b + RFC 028's archive split: `POST /webauthn/register/start` read the account it was registering a passkey for out of the request body, with no credential of any kind, and `register_finish` then issued a session for it — account takeover in two unauthenticated requests, given a user id. Exposure was none because nobody has deployed this tree. Found by half D stage 1, which recorded *"no ambient credential is ever consulted"* as a correct CSRF justification without noticing the sentence was the whole defect. Half D also found that the control three rows had just documented did not hold — `.contains("application/json")` matches a parameter, and `text/plain; x=application/json` is CORS-safelisted and preflight-free — which had been true of `/me/security/delete-account` since RFC 149 §2. Shipped 2026-11-03.**
- ✅ **v0.92.0 — RFC 141 cycles 2 and 2b: the OIDC clients screen, the CSRF control its four write routes documented and did not have, and a duplicate value that answered 500 everywhere the primary key is the uniqueness constraint. Ten shipped paths branched on a `Conflict` the classifier could not produce — six operator messages that could not be displayed, three API responses answering 500 where they document 409, and an invitation acceptance lost permanently — and one `||` repaired all ten. Nothing caught it because the in-memory test double returned the right error and the D1 adapter did not, which is now RFC 171. Shipped 2026-11-03.**
- ✅ **v0.91.2 — RFC 164 + RFC 168 + RFC 165 §3: three rules written down and never gated now have gates — `rfcs/` cross-reference links, tag-to-CHANGELOG reconciliation both directions, and staleness on four exemption lists. Six links had rotted in during the six days the sweep was being run by hand, one of them swept past by the architect's own grep. And the new checks could not have run in CI at all: no workflow fetched tags. Shipped 2026-11-03.**
- ✅ **v0.91.1 — RFC 169: the book did not contain eleven of its own eighty pages, and one page already in it linked twice to one of the missing ones under the words "Enforced by". Nine are in, two are declared out with reasons, and `drift-scan.sh` now fails when a page leaves the book or an in-book link stops resolving. Shipped 2026-11-01.**
- ✅ **v0.91.0 — RFC 152 half C: the operator console made the same `required` claim, on seven rows. Three forms got the token, five JSON endpoints now reject a cookie outright, and E6 grew from "required implies a verify call" into a census that checks the control each cell names and fails on a cell it does not recognise. Its first run found an eleven-row cell naming a CORS preflight that never happens. Shipped 2026-10-31.**
- ✅ **v0.90.0 — RFC 152 half B: the admin surfaces get the CSRF control their documentation claimed. 34 `POST` routes verify a double-submit token, E6 fails the build if any row claiming `required` stops being true, and `GET /admin/login` no longer sets a session cookie for a token it never validated — it renders a confirmation page naming whose console you are about to hold, and a new `POST` sets the cookie only after the operator submits it. Shipped 2026-10-31.**
- ✅ **v0.89.5 — RFC 167 slice 2 + RFC 028: a reader who wants to deploy now has one ordered path — `first-production-deploy.md`, rehearsed locally end to end through a real OIDC flow, which is what found the seed-key step missing from the README spine and found that `first-oidc-flow.md` cannot be run as written against production. `CHANGELOG.md` 318 KB → 42 KB under RFC 028's long-unenforced budget, with three defects in the split tool recorded. Shipped 2026-10-31.**
- ✅ **v0.89.4 — RFC 161 §9(a) + RFC 167 slice 1: the operator console's documents stop claiming features it does not have — eight contract rows, eight handler docs, the incident-response chapter, six pages' own copy — and the README gains a deploy path and loses two false claims. Shipped 2026-10-31.**
- ✅ **v0.89.3 — RFC 162: a tenant owner's first console page asked for a URL one segment short of the route that serves it, and the system-admin tenant detail page swallowed the same mistake silently; both fixed, and a check added for every URL the frontend fetches. Shipped 2026-10-30.**
- ✅ **v0.89.2 — RFC 159: ten unroutable handlers deleted, and a check that fails the build when a handler is registered nowhere — asserting its own coverage, not just the code's. Shipped 2026-10-30.**
- ✅ **v0.89.1 — RFC 160: a missing reference is classified apart from a duplicate one, so a mistyped owner id no longer reports a taken slug. Shipped 2026-10-29.**
- ✅ **v0.89.0 — RFC 158: a new tenant's owner is assigned that tenant as their home, so `/admin/t/<slug>/*` is reachable by its own administrator for the first time. Shipped 2026-10-29.**
- ✅ **v0.88.1 — RFC 157: 29 unrouted handlers deleted; unused imports/variables now deny in the Worker crate. Shipped 2026-10-29.**
- ✅ **v0.88.0 — RFC 153: an invitation grants the tenant and the role it offers. Shipped 2026-10-29.**
- ✅ **v0.87.1 — RFC 148 §7 + RFC 156: the scrub reports its outcome, and the gate set gets a gate. Shipped 2026-10-28.**
- ✅ **v0.87.0 — RFC 149, RFC 148, RFC 154: self-service deletion, the email scrub, and the second factor's audit trail. Shipped 2026-10-28.**
- ✅ **v0.86.3 — RFC 150, RFC 152 half A, RFC 155: three documented security controls get a failing witness. Shipped 2026-10-28.**
- ✅ **v0.86.2 — RFC 145 cycle 3 + the §4.2 gate; RFC 145 complete (35 routes). Shipped 2026-10-27.**
- ✅ **v0.86.1 — RFC 145 cycle 2: twelve tenant-admin dead pages. Shipped 2026-10-27.**
- ✅ **v0.86.0 — RFC 147 cycle 2, completing RFC 047. Shipped 2026-10-27.**
  **Account deletion works.** Nothing in cesauth had ever executed a deletion by
  any path: 0.85.1 stopped three endpoints claiming otherwise, and this release
  makes them real. A user requests their own deletion and sees it pending in the
  security centre from their own state, not a URL parameter; a tenant admin sees
  the queue server-rendered and can cancel or execute; the daily cron executes
  requests past their 30-day grace. Three defects underneath went with it: the
  self-service route **required an administrator** and so was unreachable by the
  only principal it existed for; `sweep_pending_deletions` was written, correct
  and **called by nothing**; and deletion audit events recorded the admin, or
  nobody, as the subject rather than the affected user. A nonexistent or
  cross-tenant id now 404s and writes **no** event, and no event is written for
  an operation that did not occur. **Removed:** the orphaned
  `deletion-requests.json`, so the route count falls 193 → 192. **Minor** —
  three documented operations begin working and a user gains a capability that
  was never reachable. **Not claimed:** that GDPR compliance is achieved (only
  that the routes do what the contract says), that previously written false
  audit rows are corrected (they remain), that deletion removes everything —
  **`invitation_tokens` is retained and carries a plain-text email**, recorded
  as a separate decision — that the admin console is complete (33 pages still
  answer 200 with Not Found), or that it works on Cloudflare — **nobody has
  deployed this tree**.

- ✅ **v0.85.1 — RFC 146, RFC 145 cycle 1, RFC 147 cycle 1, and an E3 gate fix.
  Shipped 2026-10-27.** **Everything in this release was asserting something it
  could not back.** **Three deletion endpoints stop claiming success**: each
  wrote its audit event, logged, and redirected with a success parameter without
  touching the deletion-request repository, so an admin who "executed" a
  deletion got `DeletionExecuted` in the audit log, `executed=1` in the URL, and
  no deletion — for an id that was never validated. They now emit no audit event
  and return **501**, after their existing auth and CSRF checks, and the operator
  documentation stops promising an irreversible deletion. **This is a withdrawal,
  not a fix, and deliberate** — ending a false claim implements nothing, so it
  ships ahead of the implementation; no flow is lost, because no screen links to
  the three and the self-service route has always required an admin bearer.
  **The admin CSP nonce can match its own document**: the render helper minted it
  after its caller had built the body, so each page named one nonce while its
  header named another and the inline stylesheet was blocked by its own policy —
  measured pre-fix, one request's body carried the previous request's header
  nonce. 77 call sites now render inside a closure. **Two admin pages render
  instead of answering 200 with Not Found**, including the only one of
  thirty-five an operator could reach by following a link. **A gate that could
  not see what it was written to detect** — the server-rendering check missed any
  shell call made through either wrapper, which is all thirty-five routes — now
  follows one level and re-verifies the wrapper every run. **Patch** — every item
  corrects behaviour already specified; nothing gains a capability.
  **Not claimed:** that deletion works (**nothing in cesauth has ever executed a
  deletion** — the sweep is written and called by nothing; next release), that
  the audit log is now correct (entries already written remain), that the admin
  console works without JavaScript (2 of 35 converted), that the gate now guards
  the console (7 `server`-declared rows, one level of indirection by decision),
  that the admin pages are styled (RFC 131 R3 owns that), that any CI gate is
  enforced, or that it works on Cloudflare — **nobody has deployed this tree**.

- ✅ **v0.85.0 — RFC 141 cycle 1 (+ C1-141), RFC 143 (+ C1-143). Shipped
  2026-10-25.** **The product's primary integration action has an API**:
  registering an OIDC client meant hand-writing `INSERT INTO oidc_clients (…)`
  with the columns elided and a secret hash the operator computed themselves.
  Six routes under `/admin/console/clients` replace it; the secret is shown once
  at creation and rotation and is never retrievable; validation runs through the
  code that enforces the record later, not a second copy of the rules.
  `token_auth_method` is **enforced at `/token`**, checked before any secret
  comparison, and editable where `client_type` is not. **A no-JavaScript user is
  no longer stranded at the second factor**: the server-rendered page already
  existed and was already in production, reachable only by submitting a form the
  user could not see — `GET /me/security/totp/verify` now renders it, and the
  client-rendered duplicate is deleted, taking with it a "Use a recovery code"
  link that issued a GET to a POST-only route and returned a bare 404, and a
  screen that used no localized strings where the template uses 29. A **CSRF
  control the route contract claimed and the code lacked** on
  `POST /admin/console/audit/export` now exists. **RUSTSEC-2026-0387** accepted,
  not fixed — cesauth's only path into `p256` is WebAuthn signature
  verification, which holds no secret key material — with a condition that voids
  the acceptance if cesauth ever signs with P-256. **Minor** — RFC 141 adds a
  capability; everything else is a fix. **Not claimed:** that client
  registration has a console screen (that is the RFC's second cycle), that the
  no-JS path has browser-suite coverage (it was driven with `curl` against a
  running worker, which CI does not reproduce), that any CI gate is enforced
  (RFC 142 established that required checks and pushing to `main` are mutually
  exclusive — CI reports, nothing blocks, by design), that the tag format is
  enforced (`tag_name_pattern` is unavailable on this repository, measured), or
  that it works on Cloudflare — **nobody has deployed this tree**.

- ✅ **v0.84.3 — RFC 133 half A (+ condition C1-133), RFC 142 cycle 1, and a
  dependency advisory. Shipped 2026-10-24.** **The build step is a function of
  its input, not its history**: the WebAssembly optimizer no longer reads and
  writes one path, the output directory is cleared first so a failed build
  leaves nothing stale, the scratch output lives outside the deployed asset
  directory, and an empty build fails loudly. `wasm-bindgen` measured
  deterministic. **CI had been running since April — roughly 1,650 times — and
  four of its gates were red**: fuzzing had never built (the crate was never
  excluded from the workspace; it now runs 11.7 M executions), the bundle gate
  had never passed in 149 runs and then measured the loader instead of the
  Worker (**the 2.5 MiB budget is now evaluated for the first time: 30%**), and
  the runtime smoke check and browser suite died at their deadlines during a
  214 s cold compile and now build the Worker first. **RUSTSEC-2026-0386** (an
  unsound `tokio` API cesauth never calls) fixed by upgrading 1.52.3 → 1.54.1
  rather than accepted. Four false documentation statements corrected.
  **Patch** — every item is a fix or a correction. **Not claimed:** that any CI
  gate is enforced (`main` is still unprotected, so nothing is required — the
  fourth release to say so), that the newly fixed checks are proven on pull
  requests, that the build is reproducible (new evidence says the compiler emits
  different bytes for unchanged source), that 60 s of fuzzing is coverage, or
  that it works on Cloudflare — **nobody has deployed this tree**.

- ✅ **v0.84.2 — RFC 118. Shipped 2026-09-24.** **The refresh-family
  lifecycle has an executable specification.** Rotation with reuse detection
  — the response to a stolen refresh token — was pinned only by example
  tests, and rotation bugs are sequence bugs. A reference model written from
  the contract and RFC 9700 §4.14.2, not from any store, is now run in
  lockstep with the real store over generated adversarial sequences
  (replayed retired tokens, rotate-after-revoke, tokens never issued, clock
  jumps past both deadlines, sequences that overflow the 16-entry retired
  ring), comparing every outcome **and the whole resulting state** after
  every operation. With it: 20 named invariant tests, a coverage test that
  fails when the generator stops reaching a category, normative wording on
  `RotateOutcome`, and two previously unwritten rules. **Its first run found
  a real defect:** the in-memory test double dropped the original sign-in
  timestamp that the Durable Object stores — a test-support fidelity defect
  in a `publish = false` crate, **no shipped behaviour affected**, not a
  security fix, and the third instance of that class after RFC 137 and
  RFC 140. **Patch** — a model, tests, docs and one line of a test crate.
  **Not claimed:** that the Durable Object is verified (not host-testable;
  miniflare deferred), that concurrency is proven (sequences, one thread),
  that reuse detection is newly correct (newly pinned), that any CI gate is
  enforced (`main` still has no branch protection), or that it works on
  Cloudflare — **nobody has deployed this tree**.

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

- ✅ **v0.67.0 — RFC 105 + 106 (UI/UX finishing — design tokens + Security Center i18n).**
  RFC 105: admin / tenant_admin / tenancy_console frame design-token unification —
  `DESIGN_TOKENS_FMT` is now the single source of truth; `SCOPE_TOKENS_FMT` added
  for admin-only scope colors; raw `DESIGN_TOKENS` deleted. RFC 106: Security
  Center i18n closure — 7 new MessageKey variants (EN + JA) close the JA-hardcode
  hole that v0.39.0 deferred for the TOTP enabled badge, the disable link, and
  the N=0 / N=1 / N≥2 recovery banners. Also clears 7 non-deprecated warnings
  that predated v0.66.0 (RFC 098/099 import residue + a duplicate `#[inline]`
  attribute the new Rust 1.91 compiler flagged). 1,219 tests (+15). 0 warnings.
  MessageKey catalogue: 145 → 152.

- ✅ **v0.68.0 — RFC 108 partial (route-catalog correction + end-user migration).**
  Catalog corrected: four WebAuthn paths (`PASSKEY_REGISTER_START`,
  `PASSKEY_REGISTER_FINISH`, `PASSKEY_AUTH_START`, `PASSKEY_AUTH_FINISH`)
  that never matched the worker's registered routes — silently wrong since
  v0.66.0 — now match `/webauthn/register/*` and `/webauthn/authenticate/*`.
  Added `MAGIC_LINK_VERIFY_FORM` and `TOTP_ENROLL_CONFIRM` static paths.
  End-user template migration: 15 hardcoded URLs in
  `templates/{security_center,login,totp}.rs` flow through
  `cesauth_core::routes::{me,auth}::*`. HTML-escape contract for catalog
  builder fns established (caught and fixed a regression where
  `session_revoke(id)` dropped escaping). Admin/tenant_admin/tenancy_console
  migration (~189 URLs across 44 files) + RFC 112 deferred to v0.69.0.
  1,219 tests (no change — pure refactor). 0 warnings.

- ✅ **v0.69.0 — RFC 108 catalog completion + admin/console migration.**
  Second silent v0.66.0 catalog drift caught and fixed: `tenancy_console::*`
  returned `/admin/tenancy/{slug}/...` but the worker has always registered
  `/admin/tenancy/tenants/{tid}/...`. Catalog expanded from ~57 to ~83 entries
  to cover every URL family the production templates need; every const and
  fn now mirrors a worker-registered route. Admin nav migration across all
  three frames (16 URLs). `admin/console/*` templates fully migrated (~22
  URLs across 8 files), including all parameterized routes via builder fns
  with the v0.68.0 escape contract applied. Remaining ~150 URLs in
  `tenant_admin/` and `tenancy_console/` (32 files) pushed to v0.70.0 along
  with the `scripts/drift-scan.sh` URL-hardcode rule. **RFC 112 (worker
  auth macro batch) pushed to v0.70.0** — the development environment used
  for this release cycle cannot install wasm32 or compile-verify worker
  edits; see `rfcs/proposed/112-...md` "Implementation environment". 1,219
  tests (no change — pure refactor). 0 warnings.

- ✅ **v0.70.0 — RFC 108 closure (tenant_admin + tenancy_console + drift-scan).**
  Closes the route-catalog migration begun in v0.68.0. All production
  templates in `crates/ui/src/tenant_admin/` (6 top-level + 8 forms) and
  `crates/ui/src/tenancy_console/` (5 top-level + 11 forms) now construct
  URLs via `cesauth_core::routes::*` builders — ~150 URL literals replaced
  this release; ~190 across the three-release migration. `scripts/drift-scan.sh`
  gains a per-file URL-hardcode rule that stops at `#[cfg(test)]` / `mod tests`
  markers and skips dedicated `tests.rs` files (those exist to fail on
  catalog drift). Two pre-existing orphan UIs surfaced and are intentionally
  left out of scope with module-docstring `# RFC 108 orphan UI exemption`
  notes: `tenant_admin/oidc_clients.rs` (RFC 017 wired the form but never
  the worker handler) and `tenancy_console/forms/membership_add.rs` (form
  actions POST to `.../memberships`, worker only registers `.../memberships/new`).
  **RFC 112 (worker auth macro batch) remains environment-blocked** — the
  sandbox where this release was prepared cannot install rustup / wasm32
  and so cannot verify worker edits. Pushed to v0.71.0+ contingent on
  environment. 1,219 tests (no change — pure refactor). 0 warnings.

- ✅ **v0.71.0 — RFC 109 (Audit log viewer UI surface).** New
  `/admin/console/audit` interactive viewer with actor / event /
  date-range filtering and opaque-cursor pagination. The RFC 080
  export endpoint inherits the same filter state via the viewer's
  export form, closing the "browse → filter → export" flow from PDF
  v0.50.1 page 9. Two scope amendments recorded at implementation
  time: (1) the `tenant_id` filter is deferred — the `audit_events`
  schema has no tenant_id column, adding one needs a separate
  migration RFC; (2) worker handler edits (query-param parsing for
  the new fields) are mechanical but env-blocked for compile
  verification (same posture as RFC 112). The amendments are
  documented in `rfcs/done/109-...md` §"Scope amendments at
  implementation time (v0.71.0)". 1,252 tests (+33 vs v0.70.0
  baseline). 0 warnings.

- ✅ **v0.72.0 — RFC 110 + 113 (Acceptance alignment).** RFC 110 closed as
  **verification + baseline doc + pin tests** per its own §"Open questions"
  Q1 resolution: console nav alignment confirmed a clean superset of PDF
  page 8; the four PDF page 9 "Safety controls" items plus the runbook
  link are documented gaps deferred to RFCs 110a–110e (each touches a
  different worker data source). RFC 113 ships the **UI rendering
  acceptance harness** at `crates/ui/tests/acceptance_harness.rs` —
  five frame fixtures (end-user EN + JA, three admin frames JA-only)
  × five universal invariants (`<html lang>` matches locale, skip-link,
  flash anchor, footer without version, scope badge on admin). Two
  scope amendments recorded against the original RFC 113 draft:
  footer-version invariant inverted (RFC 071 removed version captions;
  draft assumed they were still there) and frame-fixture granularity
  in place of per-route enumeration (same coverage at one-sixth the
  maintenance cost). 1,265 tests (+13 vs v0.71.0 baseline). 0 warnings.

- ✅ **v0.73.0 — RFC 107 + 111 (ADR-013 §Q4 closure).** RFC 107 adds a
  CLDR-minimal `Plural::{One, Other}` enum + `plural_for(locale, n)`
  dispatcher + `lookup_plural(key, locale, n)` parallel catalog branch
  to `cesauth_core::i18n`. First plural-aware key:
  `SecurityRecoveryRemaining` — EN now renders proper plural
  agreement (`5 valid recovery codes`); JA stays plural-invariant.
  No `icu` dependency; WASM size budget preserved. RFC 111 confirms
  UTC ISO-8601 (RFC 3339, Z-form) as cesauth's canonical date
  rendering: `cesauth_core::util::format_unix_as_iso8601` is the
  single formatter, callable from every UI / adapter / service
  layer. Per-file legacy formatters (`format_unix_local` in
  security_center.rs, `format_unix` in audit_chain.rs) removed; 4
  call sites consolidated to the canonical formatter. ADR-013 §Q3
  + §Q4 both marked Resolved with rationale text; new
  `docs/src/expert/i18n.md` digests the i18n contract.
  1,278 tests (+13 vs v0.72.0 baseline: +8 core plural rules,
  +5 ui plural-variants + RFC 111 pins). 0 warnings.

- ✅ **v0.74.0 — RFC 110b/c/d/e (Safety controls panel gap-fills).**
  Four of the five PDF v0.50.1 page 9 gap items identified in v0.72.0
  baseline shipped together. RFC 110b: Turnstile env-var presence
  → boolean indicator badge; never the secret bytes. RFC 110c:
  refresh-token reuse alerts summary — new service helper
  `count_refresh_reuse_since(repo, now - 86400)` reads
  `RefreshTokenReuseDetected` audit events via existing
  `AuditSearch::since` filter (RFC 109). UI renders `0 (clean)` or
  `N in 24h` (critical badge). RFC 110d: TOTP_SECRET_KEY presence
  → same shape as 110b. RFC 110e: `RUNBOOK_URL` env var → anchor
  with `target="_blank" rel="noopener noreferrer"`; missing URL
  surfaces an informational hint, not a broken link. New service
  composition helper `compute_safety_controls(...)` assembles the
  `SafetyControlsReport`. UI signature change:
  `safety_page(principal, report)` →
  `safety_page(principal, report, controls: Option<&SafetyControlsReport>)`
  — backward-compat via None. Pin tests flipped from negative to
  positive (8 new positive pins) and the forward-looking
  secret-leakage pin strengthened to catch env-var names. RFC 110a
  (rate-limit summary, KV-heavy) stays deferred — the
  `Option<RateLimitStatus>` field + "— (RFC 110a deferred)"
  placeholder rendering are wired now, so 110a is a single-PR finish
  when an environment with rustup/wasm32 is available.
  1,290 tests (+12 vs v0.73.0 baseline: +8 core safety_controls,
  +4 ui controls-section rendering). 0 warnings.

- ✅ **v0.78.0 — Test file modularization 100% closure (maintenance release).**
  Four splits closing out every host-buildable oversize test file.
  `tenancy/tests.rs` (664 → 27 + common + 6 siblings) using
  `pub(super) use` re-export pattern for cesauth-core types.
  `authz/tests.rs` (606 → 22 + common + 5 siblings) same pattern.
  `totp/tests.rs` (602 → 27 + 8 siblings) using
  sibling-helper-import pattern for `rfc6238_vectors::rfc_secret`.
  `i18n/tests.rs` (530 → 60 + 3 siblings).
  Total v0.75.0–v0.78.0: 9 test files (8,908 lines) reorganized
  into 63 focused files, every one under 500 ELOC. 1,290 tests
  pass identically across all four releases — zero-behaviour-delta
  refactor track confirmed.
  Only `worker/flash/tests.rs` (560 lines) remains over threshold,
  env-blocked (wasm32-only); ships when rustup/wasm32 is available.

- ✅ **v0.77.0 — Test file modularization closure (maintenance release).**
  Three splits in one release closing out the dev-guideline 500-ELOC
  threshold for the four biggest test files. `migrate/tests.rs`
  (1,154 → 247 + 6 siblings), `tenant_admin/tests.rs`
  (895 → 27 + common + 6 siblings), `migration_chain.rs`
  (881 → 30 + common + 6 siblings). Documented the
  cargo `tests/` directory wrinkle: integration tests need explicit
  `#[path]` attributes for subdirectory submodules.
  Three small overages remain (`tenancy/tests.rs` 664,
  `authz/tests.rs` 606, `totp/tests.rs` 602) — flagged as
  follow-up work. 1,290 tests pass identically across v0.75.0→v0.77.0.

- ✅ **v0.76.0 — Test file modularization continued (maintenance release).**
  Split the second-largest test file
  (`crates/core/src/service/introspect/tests.rs`, 1,519 lines) into
  6 sibling files under `tests/` plus a slim base `tests.rs` (348
  lines). The original file already had clean internal organization
  (each test category in a nested `mod foo` block), so the split is
  the "unwrap-mod-block" pattern — lower-disruption than v0.75.0's
  templates split. Shared `StubFamilyStore` and helpers stay in the
  base `tests.rs`; sibling files reach them via `use super::*`. No
  behaviour changes; 1,290 tests pass identically. Drift-scan
  exemption (`*/tests/*.rs`, added in v0.75.0) covers the new
  layout without script changes.

- ✅ **v0.75.0 — Test file modularization (maintenance release).**
  Split the largest single test file (`crates/ui/src/templates/tests.rs`,
  2,057 lines) into 7 per-feature submodules under
  `templates/tests/`. All submodules now under the 500-ELOC
  "strongly recommended split" threshold from the dev guidelines.
  Cross-module fixtures (`make_state`, `sample_item`) moved to
  `common.rs`. Drift-scan exemption extended from `*/tests.rs` to
  `*/tests/*.rs` to preserve the existing tests-as-drift-detectors
  contract. No behaviour changes; 1,290 tests pass identically.
  Other oversize test files (introspect, migrate, tenant_admin,
  migration_chain) flagged for future maintenance releases.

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

- ✅ **v0.66.0 — RFC 096-103 (codebase audit remediation).**
  Zero non-deprecated warnings. Shared util.rs (5 constant_time_eq → 1, 3 ISO-8601 → 1).
  timing.rs (7 TTL constants). routes.rs (165 paths). i18n/mod.rs split (lookup 684 lines → 8 groups).
  templates/ split (1537 lines → 4 files). admin/service/ split. Auth boilerplate macros.
  1,204 tests (+12 util).

- ✅ **v0.65.0 — RFC 092-095 (SaaS acceptance criteria + docs).** ER diagram,
  acceptance report, feature flag verification. 1,192 tests.

- ✅ **v0.64.0 — RFC 085–091 (Core test coverage).** JWT signer 10 tests,
  authz/service 14 tests, i18n inline 6 tests, admin/service 6 tests. Cron pass KV
  record writing (RFC 090). Total: 1,192 tests (+36).

- ✅ **v0.63.0 — RFC 079–084 (P2 operations UX + UI consistency).**
  RFC 079: Magic Link not-configured notice (operator boundary). RFC 080: audit log
  filtered export CSV/JSONL with AuditExported event. RFC 081: cron pass status
  surface (/admin/console/operations, KV-backed). RFC 082: design token unification
  (--success/--warning/--danger aliases). RFC 083: rollback hint (already existed).
  RFC 084: sessions drift note. 1,156 tests. Routes: 165.

- ✅ **v0.66.0 — RFC 096-103 (codebase audit remediation).**
  Zero non-deprecated warnings. Shared util.rs (5 constant_time_eq → 1, 3 ISO-8601 → 1).
  timing.rs (7 TTL constants). routes.rs (165 paths). i18n/mod.rs split (lookup 684 lines → 8 groups).
  templates/ split (1537 lines → 4 files). admin/service/ split. Auth boilerplate macros.
  1,204 tests (+12 util).

- ✅ **v0.65.0 — RFC 092-095 (SaaS acceptance criteria + docs).** ER diagram,
  acceptance report, feature flag verification. 1,192 tests.

- ✅ **v0.64.0 — RFC 085–091 (Core test coverage).** JWT signer 10 tests,
  authz/service 14 tests, i18n inline 6 tests, admin/service 6 tests. Cron pass KV
  record writing (RFC 090). Total: 1,192 tests (+36).

- ✅ **v0.63.0 — RFC 079–084 (P2 operations UX + UI consistency).**
  Magic Link not-configured notice, audit log export CSV/JSONL, cron pass status surface,
  design token unification, sessions drift note. 1,156 tests. Routes: 165.

- ✅ **v0.62.0 — RFC 071–078 (UI/UX alignment from design specification).**
  P0: footer version hygiene, html lang locale binding, scope badge CSS, generic auth
  failure audit + MagicLinkMismatch→400 fix. P1: Security Center mobile summary card
  (8 MessageKey, WCAG 1.4.1), recovery code save-confirmation gate (CSRF form, server
  validation), skip-to-content link (WCAG 2.4.1 all frames), tenant admin UI full i18n
  (35 MessageKey, JA-only rendering tests). 1,138 tests. MessageKey catalog: 145.

- ✅ **v0.61.0 — RFC 059–070 (test coverage completion + §16.7/§16.8 docs + UI pages).**
  RFC 059: admin/policy.rs (13 tests) + oidc/introspect.rs (8 tests).
  RFC 060: jwt/claims.rs (6 tests). RFC 065: oidc/token.rs (13 tests).
  RFC 069: webauthn/cose.rs (7 tests). RFC 061-062: data-model.md,
  admin-operations.md, migration-procedures.md (§16.7 complete).
  RFC 066-067: tenant admin UI — invitation page + deletion requests page.
  RFC 068: POST /admin/tenancy/tenants/:id/suspend and /restore (§16.8).
  RFC 070: versions_mapping.txt update. Total: **1,100+ tests**.

- ✅ **v0.60.0 — RFC 059-064 (coverage + SaaS §16.7 documentation).**
  admin/policy.rs tests (13), oidc/introspect.rs tests (8), jwt/claims.rs
  tests (6). data-model.md ER diagram, admin-operations.md, migration-
  procedures.md. SUMMARY.md updated. 1,089 tests.

- ✅ **v0.59.0 — RFC 054-058 (OIDC/PKCE, tenancy tests, soft-delete, TOTP, E2E).**
  PKCE tests (+9), authorization tests (+4), tenancy/service.rs tests (12),
  soft-delete service (soft_delete_tenant/org/group + suspend/restore), TOTP
  storage.rs tests (6), E2E onboarding scenarios (5 — §16.2/16.4/16.6). 1,062 tests.

- ✅ **v0.58.0 — RFC 049-053 (accept-invite, SQL validation, tenant_id, authz, sessions).**
  /accept-invite full CloudflareInvitationRepository implementation. migrate-test
  SQL queries validated (8 tests). authenticators.tenant_id added (migration 0020,
  SCHEMA_VERSION 20). authz hardening (8 security tests). SessionCreated/Revoked/
  Expired/MfaVerified EventKind. 1,023 tests.

- ✅ **v0.57.0 — RFC 045-048 (audit events, worker layers, D1 adapters, billing).**
  6 new EventKind (Invitation×3 + Deletion×3). Invitation + deletion worker routes.
  CloudflareInvitationRepository + CloudflareDeletionRequestRepository D1 adapters.
  InMemory adapters. sweep_pending_deletions cron. billing change_plan / is_feature_
  enabled / check_quota (9 tests). 1,005 tests.

- ✅ **v0.56.0 — RFC 040-044 (OIDC userinfo, token refactor, invitations, deletions).**
  GET/POST /userinfo endpoint (10 tests). TokenDeps + TokenConfig refactor.
  Preview-and-apply LOG_LEVEL adoption. invitation_tokens table (migration 0018,
  11 tests). deletion_requests table (migration 0019, 8 tests). CoreError::Conflict.
  996 tests, SCHEMA_VERSION 19.

- ✅ **v0.55.0 — RFC 030-039 (P0/P1 review fixes: security, CSP nonces, id_token nonce,
  mailer security, /userinfo discovery, CI hardening).**
  Category::Magic, MagicLinkMailer dyn-free, id_token nonce, auth_time in
  FamilyState, /introspect tenant boundary, request_id audit chain,
  docs cleanup, CI test/clippy/wasm/deny gates. 963 tests.

- ✅ **v0.54.0 — RFC 001 + RFC 013/025/027 + RFC 020-029 (SaaS multi-tenancy core).**
  id_token issuance (OIDC Core §3.1.2.2). schema_meta, 0004 FK repair, COLLATE
  NOCASE fix. Permission catalog sync. ON DELETE CASCADE. Tenant boundary integrity.
  migration 0001-0017. WebAuthn tenant isolation. Batch authz. Admin console
  preview-and-apply. TOTP unconfirmed sweep. Introspect rate limit. 958 tests.

- ✅ **v0.53.0 — RFC 014-018 (audit hash chain, id_token ADR, RFC 018 preview infra).**
  Audit hash chain (DO-serialized). id_token design (ADR-008). Preview-and-apply
  infrastructure (mint_preview_token / verify_preview_token). 888 tests.

- ✅ **v0.52.1 — RFC 012 + RFC 007 (doc/repo hygiene + attack surface review cadence).**
  Patch release. README and intro.md factual errors corrected (admin console
  existence, audit→D1 not R2). `migrate.rs` 2568-line monolith split into
  7 focused submodules (facade re-exports unchanged public API; all 29 tests
  pass). `scripts/drift-scan.sh` + `.github/workflows/drift-scan.yml` added
  for stale-phrase detection on every PR. `wrangler.toml` RATE_LIMIT=DO
  comment added. RFC 007 process doc at
  `docs/src/expert/attack-surface-review-cadence.md`. Both RFCs moved to
  `rfcs/done/`. 888 tests pass.

- ✅ **v0.52.0 — RFC 006 + RFC 019 (CSP nonces + RFC lifecycle policy).**
  Minor bump because RFC 006 changes the observable CSP header for all HTML
  responses. `CspNonce` type + `build_csp_with_nonce` in cesauth-core.
  `set_render_nonce` / `render_nonce` thread-local in cesauth-ui (no public
  API change). Per-request nonce injected into all inline `<style>` and
  `<script defer>` tags via 5 frame functions. Worker HTML handlers generate
  nonce and call `set_render_nonce` before rendering. Per-route CSP strings:
  `'unsafe-inline'` → `'nonce-{n}'`. 15 core + 5 UI nonce tests. 859 tests
  pass. RFC 019: `rfcs/` 4-folder lifecycle structure (proposed/ / done/ /
  archive/), written policy in archive/019-rfc-lifecycle-policy.md.

- ✅ **v0.51.2 — RFC 005 (`cargo fuzz` for JWT parser).**
  Patch release. `fuzz/` crate (NOT workspace member) + one fuzz target
  (`jwt_parse`) exercising `verify` and `verify_for_introspect` under
  libFuzzer. 10-file seed corpus. GH Actions one-shot job (60 s) on PRs
  touching JWT or fuzz code. `.gitignore` and workspace comment updated.
  Zero production code change.

- ✅ **v0.51.1 — RFC 004 + RFC 003 (WebAuthn typed errors + proptest).**
  Patch release. Additive wire change (`kind` field on WebAuthn errors)
  + dev-dep addition only.

  **RFC 004**: `cesauth_core::webauthn::error` — `WebAuthnErrorKind` enum
  with six variants and `classify(detail) -> WebAuthnErrorKind`. Worker
  `oauth_error_response` surfaces `kind` in the JSON body for WebAuthn
  failures only; diagnostic detail stays server-side (audit + logs).
  10 unit tests + 3 worker error-shape pins.
  **RFC 003**: `proptest = "1"` as workspace dev-dep. Two new property-based
  test modules: `jwt/proptests.rs` (5 properties — sign/verify round-trip,
  single-byte tamper, wrong-key rejection, magic-link round-trip, tamper
  rejection) and `oidc/authorization/redirect_uri_proptests.rs` (7 properties
  — exact-match, no-trailing-slash, no-suffix, port-explicit-vs-default,
  http-vs-https, case-sensitive). 481 core tests pass (was 459).

- ✅ **v0.51.0 — RFC 010 + RFC 002 (MagicLinkMailer port + schema drift fix).**
  Minor bump because RFC 010 introduces operator-visible configuration knobs
  (three optional env vars for the HTTPS provider adapter).

  **RFC 010**: `MagicLinkMailer` trait (`cesauth-core::magic_link::mailer`)
  with `MagicLinkPayload`, `MagicLinkReason`, `DeliveryReceipt`, `MailerError`.
  Four reference adapters in `cesauth-adapter-cloudflare::mailer`:
  `DevConsoleMailer` (local dev only, never logs OTP), `UnconfiguredMailer`
  (default fallback, audits misconfig), `ServiceBindingMailer` (CF service
  binding to operator mail worker — preferred), `HttpsProviderMailer`
  (SendGrid v3-compatible POST). Worker factory `crate::adapter::mailer::from_env`
  selects the adapter from env. Both Magic Link issuance routes
  (`routes::magic_link::request`, `routes::api_v1::anonymous` promote path)
  now call the mailer port instead of writing to the audit log. Two new audit
  kinds: `MagicLinkDelivered`, `MagicLinkDeliveryFailed` (keyed on `kind`
  field: `transient` / `permanent` / `not_configured`). ADR-015 Accepted.
  New operator chapter `docs/src/deployment/email-delivery.md`.
  **RFC 002**: `migrations/0001_initial.sql` column comment corrected from
  `argon2id(secret)` to `sha256_hex(secret)`. `service::client_auth` module
  doc updated with RFC 002 resolution rationale. 820 tests pass (was 817).
  No schema migration; new env vars are all optional; existing behavior
  unchanged for deployments that don't configure a provider.

- ✅ **v0.50.3 — RFC 008 + RFC 009 + RFC 011 (security hardening patch).**
  Ships the Tier-0 production-blocker and Tier-1 hardening items from the
  external codebase review that do not require new operator-visible
  configuration knobs.

  **RFC 008 (P0)**: OTP plaintext removed from audit log on every Magic
  Link issuance. `code_plaintext` renamed to `delivery_payload`. Static-
  grep pin test prevents reintroduction. Operator runbook for purging
  already-persisted rows and re-baselining the hash chain added to
  `docs/src/deployment/runbook.md`. **RFC 009 (P0)**: `introspect_token`
  no longer takes `expected_aud` — access tokens carry `aud = client.id`
  not `aud = issuer`; the pre-v0.50.3 verifier rejected every valid
  production access token. New `verify_for_introspect()` in jwt/signer
  is the introspect-only relaxed path. Audience-gate client lookup is now
  fail-closed: `Ok(None)` → HTTP 401 + `IntrospectionRowMissing` audit
  event; `Err(_)` → HTTP 503. Test fixture corrected to `AUD = "client_X"`.
  Three regression tests added. **RFC 011 (P1)**: `csrf::mint()` → `Result`,
  fail HTTP 500 on CSPRNG failure; `var_u32_bounded` helper rejects negative
  rate-limit env values (previously silently disabled limits via `as u32`
  wrap); duplicate session-route block removed from `lib.rs`;
  `no_duplicate_route_registrations` test added; `012-session-hardening.md`
  marked Superseded. 817 tests pass (was 814). No schema/wire/DO changes;
  `/introspect` behavior change: now returns correct `active: true` for
  valid access tokens.

- **v0.50.2 production-blocker sweep — external review remediation.**
  An external Rust + Cloudflare codebase review of v0.50.1
  surfaced three production blockers, three security
  hardening items, and four quality-and-operations items.
  Independently verified against the source tree. Triaged
  into RFCs 008-014 in [`rfcs/`](../rfcs/) for handover to
  implementer.

  **Production blockers (Tier 0, ship in v0.50.2)**:

  - ✅ **RFC 008 — Eliminate plaintext OTP in audit log
    [P0]** — shipped in v0.50.3. `worker/src/routes/magic_link/request.rs:170-178`
    and `worker/src/routes/api_v1/anonymous.rs:254-264`
    write the Magic Link OTP plaintext into
    `EventKind::MagicLinkIssued` audit `reason` on every
    issuance, violating the project's own self-declared
    "No token material ever" invariant from
    `worker/src/audit.rs`. Anyone with audit-read access
    (operator D1 read role, Logpush forwarder, SIEM
    operator, anyone running `cesauth-migrate export`,
    backup restorer) can log in as any user who used Magic
    Link or anonymous-promote during the retention
    window. Fix: drop `code_plaintext` from both audit
    sites; add static-grep pin test to prevent
    reintroduction; rename `code_plaintext` →
    `delivery_payload` to signal intent; ship operator
    runbook for purging already-leaked rows + chain
    re-baseline. RFC 008 details all 6 implementation
    steps.

  - ✅ **RFC 009 — Introspection access-token `aud`
    correctness + audience-gate fail-closed [P0 + P1]** — shipped in v0.50.3.
    Tokens minted with `aud = client.id`
    (`core/src/service/token.rs:115,277`); verifier uses
    `expected_aud = issuer`
    (`worker/src/routes/oidc/introspect.rs:202-208`).
    **Tests pass because fixture sets `ISS == AUD` (line
    78-79 of `service/introspect/tests.rs`)**, masking
    the production bug. Result: `/introspect` returns
    `{"active":false}` for every valid access token in
    production. ADR-014 §Q1's audience gate
    consequently never fires (it gates on active
    responses that never come back). Companion P1: the
    audience-gate's client lookup
    (`introspect.rs:97-117`) silently fails open on D1
    storage error, defeating the security boundary
    operators opted into. Fix: remove `expected_aud`
    from `introspect_token` (audience gate becomes
    canonical aud check); update test fixture to
    `AUD = "client_X"`; harden gate to fail-closed (HTTP
    503 on storage error, HTTP 401 on row missing with
    new audit kind `IntrospectionRowMissing`); amend
    ADR-014 §Q1 with v0.50.2 tightening note. RFC 009
    details all 9 implementation steps.

  - ✅ **RFC 010 — Magic Link real delivery (mailer port +
    provider adapters) [P0]** — shipped in v0.51.0. The development
    directive declares a `MagicLinkMailer` trait that
    operators implement; **workspace-wide grep returns
    zero hits** — no such trait exists. The audit log
    IS the OTP delivery mechanism in cesauth today
    (which is why RFC 008's plaintext-leak exists at
    all). Without a real mailer contract, RFC 008's fix
    will not stay fixed: the next operator under
    deadline pressure reintroduces the audit-as-delivery
    hack. Fix: build the trait the directive claims
    exists (`MagicLinkMailer` in `cesauth-core` with
    audit-disjoint crate boundary); ship 4 reference
    adapters (Cloudflare service binding, HTTPS
    provider, dev console with `WRANGLER_LOCAL=1` gate,
    `UnconfiguredMailer` fallback that surfaces misconfig
    via audit); new audit kinds `MagicLinkDelivered` /
    `MagicLinkDeliveryFailed`; new operator chapter
    `docs/src/deployment/email-delivery.md`; ADR-015
    drafted alongside graduating to Accepted on ship.
    RFC 010 details all 6 implementation PRs.

  - ✅ **RFC 011 — Worker-layer hardening [P1 + P2]** — shipped in v0.50.3. Bundle
    of four mechanical fixes:
    (1) `csrf::mint()` swallows `getrandom` error with
    `let _ =` — RNG failure produces a constant predictable
    token. Fix: `Result`-ize, audit `CsrfRngFailure`
    kind, fail HTTP 500.
    (2) `var_parsed_default(...)? as u32` in `config.rs:126,134`
    silently wraps negative values to huge u32, disabling
    rate limits. Fix: `var_parsed_u32_bounded` with
    explicit non-negative + sane upper bound check.
    (3) `worker/src/lib.rs:161-168` and `:193-200`
    register the same three `/me/security/sessions` routes
    twice (merge-conflict residue from v0.35.0). Fix:
    delete second block; uniqueness pin test.
    (4) `docs/src/expert/adr/012-session-hardening.md`
    (older draft) and `012-sessions.md` (canonical) both
    exist. Fix: header `012-session-hardening.md` as
    Superseded. May ride along v0.50.2 or land in
    v0.50.3 depending on PR review bandwidth.

  **Quality / scaling work (Tier 3, defer behind v0.50.2)**:

  - **RFC 012 — Doc and repo hygiene**. README claims
    "No management GUI" (false — admin console since
    v0.3.0) and "land in R2" (false — R2 audit removed
    v0.32.0); `crates/core/src/migrate.rs` is 2568
    lines (development directive's 800-line cap);
    development directive itself describes rate-limit as
    KV (actually DO); inline comments reference removed
    R2 audit subsystem. Fix: README rewrite, mechanical
    `migrate.rs` split into 9 submodules under 500 lines
    each, dev directive corrections + move into
    `docs/src/expert/development.md`, drift-scan CI
    workflow with stale-phrase pattern list.

  - **RFC 013 — Operational envelope**. Cesauth has
    implicit Cloudflare plan assumptions never
    documented: cron passes walk 1000 rows × DO call
    each (Free plan subrequest cliff at 50);
    `/introspect` hot path issues multiple D1 reads +
    DO calls (Free plan D1 query cliff at 50);
    monolithic worker bundle never measured against
    Free 3 MB / Paid 10 MB ceiling; `nodejs_compat`
    enabled despite no Node API runtime use. Fix:
    ADR-016 declares Paid plan as floor; bundle-size CI
    gate at 7 MB gzipped (70% of Paid ceiling);
    configurable cron batch sizes for each pass;
    `nodejs_compat` removal or in-tree justification;
    new `docs/src/deployment/operational-envelope.md`
    chapter with per-request budget tables; new
    `docs/src/deployment/bundle-history.md` trend
    record.

  - **RFC 014 — Audit append performance**. D1
    contention concern under high-rate audit events
    (`/introspect`-heavy deployments). Path A
    (acceptance + telemetry): instrument
    `audit::append` with latency / retry warnings,
    document ~100/s sustained ceiling, ship operator
    runbook. Path B (DO-serialized append, ADR-017):
    deferred until Path A telemetry triggers — single
    new DO class + adapter + migration; chain integrity
    preserved.

  - **RFC 015 — Request traceability**. Operator
    follow-up question on logging completeness: log
    framework is well-designed (categorized,
    level-gated, sensitivity-gated) but no
    correlation across log lines from the same
    request, no cross-link between log and audit, no
    consistent HTTP request lifecycle log. Adds:
    `cf-ray`-derived `request_id` threaded through
    `LogConfig` and `NewAuditEvent`; one HTTP
    lifecycle log per request as middleware
    (replaces ad-hoc per-handler `Category::Http`
    emissions, net log volume same or fewer); new
    nullable `audit_events.request_id` column
    (SCHEMA_VERSION 10 → 11; non-chained, additive).
    **Deliberately documents the absence of a
    file-writing logger** as ADR-018: Cloudflare
    Workers has no filesystem; persisting per-line
    to KV/R2/D1 contradicts the security posture and
    duplicates audit/log governance — operator
    question on this is answered by ADR-018, not by
    implementation. Coordinates with RFC 013
    (operational envelope) since both touch
    observability.

  **Tier 4 — Admin UX hardening (defer behind P0
  sweep + Tier 3)**: a third source — an external
  UI/UX design update reviewing v0.50.1 — surfaced
  three admin-surface gaps not covered by the
  external code review or operator logging
  follow-up. Triaged into RFCs 016-018:

  - **RFC 016 — Admin scope badge standardization**.
    Currently the three admin frames
    (`/admin/console/*` system, `/admin/tenancy/*`
    tenancy, `/admin/t/<slug>/*` tenant) have
    visually distinct chrome but no semantic "you
    are operating in scope X" badge consistent
    across all three. Adds `ScopeBadge` enum
    (System/Tenancy/Tenant(slug)) + 3 colour tokens
    (purple/blue/green, deliberately distinct from
    semantic success/warning/danger/info) + 3
    MessageKey variants. Single-place chrome change
    that lets operator + screenshot-reviewer read
    scope as a first-class element rather than
    incidental styling.

  - **RFC 017 — OIDC client audience-scoping admin
    editor**. v0.50.0 shipped the audience-scoping
    schema + gate but explicitly deferred the
    admin UI ("Admin console UI for this is out
    of v0.50.0 scope"). Operators currently must
    run `wrangler d1 execute "UPDATE oidc_clients
    SET audience = ? WHERE id = ?"` against
    production. RFC 017 adds the tenant admin
    editor surface with explicit 3-state form
    (Unscoped/Scoped+empty/Scoped+value)
    distinguishing NULL vs `""` vs `"value"`
    semantics, per-tenant uniqueness check with
    `?force=1` override, new audit kind
    `OidcClientAudienceChanged` with before/after
    payload, audit-trail section showing recent
    changes for the client.

  - **RFC 018 — Preview-and-apply pattern for
    destructive admin operations**. The deck's
    "状態 → 影響 → 実行 → 監査" framing; current
    admin console largely lacks the explicit
    impact step (config_edit, token rotation, etc.
    apply directly on submit). Establishes
    reusable infrastructure (`ImpactStatement`,
    HMAC-signed `PreviewToken` with 5-min TTL,
    paired `OperationPreviewed`/
    `OperationApplied` audit events). First
    adopters: LOG_LEVEL change, token rotation,
    audience editor (RFC 017 ideally rides on
    this). ADR-019 establishes the convention.

  All three Tier 4 RFCs ship after Tiers 0-3
  (production blockers + worker hardening +
  quality + operations). Recommended placement:
  v0.52.x or 0.53.0 in the order RFC 016 (chrome,
  ships anywhere) → RFC 018 (pattern infra) → RFC
  017 (rides on the pattern).

- **Security track — phased rollout.** Eleven releases of focused
  security work, ordered by impact-vs-effort. Each is small
  enough to ship cleanly without overlap. Originally framed as
  eight phases; v0.27.0 split into 2a (storage) + 2b (routes)
  mid-implementation, then v0.28.0 split again into 2b
  (presentation) + 2c (routes) + 2d (polish) — adding three
  phases total. Each split keeps releases review-able rather
  than shipping a giant change-set.

  - **0.24.0** ✅ — `SECURITY.md` improvements (severity table,
    known-limitations subsection, see-also cross-links;
    pre-existing policy was already comprehensive) + CSRF
    audit deliverable (`docs/src/expert/csrf-audit.md`,
    per-route inventory with mechanism per route, test
    coverage, re-audit cadence) + CSRF gap fill on
    `/magic-link/verify` (token check, JSON-path exempt) +
    dependency-scan automation review (verified the existing
    `.github/workflows/audit.yml` is comprehensive, documented
    the alert path in `docs/src/expert/security.md`'s new
    "Dependency vulnerability scanning" section). 6 new tests
    pinning the CSRF field contract on `VerifyBody` and
    `RequestBody`. Total 413 passing.
  - **0.25.0** ✅ — Email verification flow audit + gap fill +
    OIDC discovery doc honest reset. Audit deliverable
    (`docs/src/expert/email-verification-audit.md`) documents the
    9-row per-path table, the meaning of `email_verified=true`,
    and the discovered OIDC `id_token` issuance gap. **Concern 2
    fix**: returning-user Magic Link verify now flips
    `email_verified=true` when previously false (best-effort
    UPDATE; skip-write optimization for already-verified rows).
    **Discovery doc honest reset**: `id_token_signing_alg_values_supported`
    and `subject_types_supported` fields removed from wire output,
    `openid` removed from `scopes_supported` (now
    `["profile", "email", "offline_access"]`). Discovery is now
    RFC 8414 (OAuth 2.0 metadata), not OIDC Discovery 1.0 —
    accurate to what the implementation actually delivers.
    **`magic_link_sent_page()` UX bug fix** (folded in from
    v0.24.0 audit): template now takes `handle` and `csrf_token`
    parameters, both rendered as escaped hidden inputs; both
    callers in `/magic-link/request` (rate-limited path with
    placeholder UUID handle, happy path with real handle)
    updated. **ADR-008 drafted**: `id_token` issuance design,
    queued for implementation when scheduling permits (currently
    deferred behind TOTP track per security-track sequencing —
    see below). 14 new tests (8 discovery shape, 6 templates).
    Total 451 passing.
  - **0.26.0** ✅ — TOTP Phase 1: ADR-009 Draft + schema
    migration 0007 + `cesauth_core::totp` library skeleton
    (RFC 6238 generator and verifier with skew tolerance,
    recovery code generator, AES-GCM encryption helpers).
    SCHEMA_VERSION bumped 6 → 7. No HTTP routes, no
    enrollment UI, no verify wire-up — those are Phase 2.
    51 new tests including 5 RFC 6238 reference vectors.
    Total **502 passing**.
  - **0.27.0** ✅ — TOTP Phase 2a: storage layer.
    `cesauth_core::totp::storage` port traits, in-memory
    adapters, D1 adapters, `Challenge::PendingTotp` variant,
    `TOTP_ENCRYPTION_KEY`/`TOTP_ENCRYPTION_KEY_ID` env-var
    parsing in worker config. The original v0.27.0 plan
    bundled storage + routes; mid-implementation the
    storage layer alone proved review-able as its own
    release. 24 new tests. Total **526 passing**.
  - **0.28.0** ✅ — TOTP Phase 2b: presentation layer.
    Three new `cesauth_ui::templates` (enroll page,
    recovery-codes page, verify page) with 18 tests pinning
    CSRF inclusion / escape behavior / `<details>` placement
    of the recovery alternative form / no-email-leak from
    the verify page. New `cesauth_core::totp::qr` module
    with `otpauth_to_svg` using `qrcode` 0.14 at EcLevel::M,
    240 px, deterministic black-on-white. New
    `cesauth_worker::routes::me::auth::resolve_or_redirect`
    centralizing the cookie → session → 302-to-/login
    pipeline for `/me/*` routes. Workspace dep added:
    `qrcode = 0.14`. The original v0.28.0 plan bundled
    presentation + routes; mid-implementation the
    presentation layer alone proved review-able. 25 new
    tests. Total **551 passing**.
  - **0.29.0** ✅ — TOTP Phase 2c: HTTP routes + verify gate.
    Five new routes wired in `worker::lib::main`: `GET` and
    `POST` enroll, `GET` and `POST` verify, `POST` recover.
    Verify gate insertion in `post_auth::complete_auth` —
    for `AuthMethod::MagicLink` after step 1 (AR taken),
    checks `find_active_for_user`, on Some carries AR
    fields inline into `Challenge::PendingTotp` (no chained
    handle) and 302s to verify page. WebAuthn paths bypass.
    `complete_auth_post_gate` extracted from the original
    `complete_auth` body so both no-gate and post-verify
    paths share the same session-start/AuthCode-mint logic.
    Two new short-lived cookies introduced: `__Host-cesauth_totp`
    (5 min, SameSite=Strict, gate handle) and
    `__Host-cesauth_totp_enroll` (15 min, SameSite=Strict,
    enrollment row id). 12 new cookie-shape tests pinning
    Max-Age preservation, prefix integrity, TTL bounds, and
    distinct-cookie-name property. ~800 lines of route
    handlers covering enroll / verify / recover. 12 new
    tests. Total **563 passing**.
  - **0.30.0** ✅ — TOTP Phase 2d: polish + ADR Accepted.
    Disable flow (`GET/POST /me/security/totp/disable`) with
    minimal single-page confirmation. Cron sweep extension —
    drops `confirmed_at IS NULL AND created_at < now - 24h`
    rows after the existing anonymous-trial sweep on the same
    cron tick. `RedactionProfile.drop_tables` field; both
    built-in profiles (`prod-to-staging`, `prod-to-dev`) drop
    both TOTP tables (ADR-009 §Q5/§Q11). New
    `TotpAuthenticatorRepository::delete_all_for_user` trait
    method + adapters. New chapter
    `docs/src/deployment/totp.md` (~270 lines) covering
    encryption key provisioning, key rotation procedure with
    explicit caveat that dual-key resolution is not yet
    implemented (workaround: re-enroll users), admin reset
    path for lockout recovery, cron sweep semantics,
    operational invariants, diagnostic queries. Pre-prod
    release gate updated. **ADR-009 graduates `Draft` →
    `Accepted`** — design validated end-to-end across 5
    releases. 10 new tests (3 redaction + 5 disable template
    + 2 adapter delete_all_for_user). Disable flow is
    intentionally minimal — single-page confirm, silent
    redirect, no flash messages. The UX work (flash
    infrastructure, `/me/security` index, error-slot in
    enroll template, CSS for warning/danger states, handler
    integration tests) consolidates in the next release per
    the user-stated project value. **TOTP track
    feature-complete for the 0.x series.** Total **573
    passing**.

  After this track completes (now 11 phases instead of the
  original 8 — the v0.27.0 split added one and the v0.28.0
  split added two more), the schedule reverts to the
  feature track AFTER one UI/UX-focused release per the
  user-stated project value:

- **UI/UX iteration release.**
  - **0.31.0** ✅ — UI/UX improvements at TOTP-track-completion
    boundary, per user-stated project value "重要な予定が完了
    したタイミングで、UI/UX 改善に取り組みます". Shipped:
    P0-A `/me/security` Security Center index page (primary
    auth method label, TOTP enabled/disabled badge, recovery
    code remaining count with 4-tier rendering N=10/2-9/1/0,
    conditional enroll/disable link, anonymous-suppression
    variant); P0-B flash-message infrastructure
    (`__Host-cesauth_flash` cookie with HMAC + closed token
    table, `flash_block` template, all 4 success/info/warning
    paths wired: TOTP enabled/disabled/recovered + logged-out);
    P0-C `error: Option<&str>` slot on `totp_enroll_page` with
    autofocus on the code input; P0-D 8 design tokens
    (`--success`, `--success-bg`, `--warning`, `--warning-bg`,
    `--danger`, `--danger-bg`, `--info`, `--info-bg`) + dark-mode
    `@media` overrides + `.flash--*` and `.badge--*` modifier
    classes + `button.danger` / `button.warning` rules +
    `.visually-hidden` utility (this fixed a latent bug — the
    class was already referenced but the rule was missing);
    P1-A `validate_next_path` allowlist (`/me/*` + `/`)
    + `__Host-cesauth_login_next` cookie + threading through
    `complete_auth` → `complete_auth_post_gate`; new
    `docs/src/expert/cookies.md` (privacy notice covering all
    7 cookies, EDPB Guidelines 5/2020 rationale for "strictly
    necessary"). 614 → ~680 tests. Plan v2 §6.4 split policy
    invoked: P1-B (TOTP handler integration tests) deferred to
    v0.31.1 — see entry below. The pure-helper extracts
    (`attempts_exhausted`, `DISABLE_SUCCESS_REDIRECT`) shipped
    here as honest minimum coverage at this layer.

  - **0.31.1** ✅ shipped as **v0.32.1** — TOTP handler
    integration tests (P1-B split from v0.31.0) landed via
    Approach 2 (decision-extraction refactor) on top of the
    v0.32.0 audit-log hash-chain release rather than as a
    separate v0.31.x branch. Six handlers were refactored into
    pure-ish `decide_*` functions plus thin Env-touching
    wrappers: `disable::post_handler`, `recover::post_handler`,
    `verify::get_handler`, `verify::post_handler`,
    `enroll::get_handler`, `enroll::post_confirm_handler`.
    Each `decide_X` takes trait-bounded `&impl AuthChallengeStore`
    / `&impl TotpAuthenticatorRepository` /
    `&impl TotpRecoveryCodeRepository` references, returns an
    enum capturing the decision outcome plus any data the
    handler needs to build the response. Tests construct
    in-memory adapters from `cesauth-adapter-test` and exercise
    the full branch table per handler (3-10 tests each, 40
    total). Production wiring unchanged — handler signatures
    are signature-compatible. `unimplemented!()` stub repos
    used to pin port-surface regressions: a passing test
    confirms the decision didn't widen its port contract.
    Released as v0.32.1 because the user explicitly authorized
    "(α) v0.32.0 の上に v0.32.1 として出す" during the
    planning conversation; CHANGELOG entry frames it as
    "deferred from v0.31.0, landing on v0.32.x line". 717 →
    757 tests (+40).

- **Audit log integrity track.**
  - **0.32.0** ✅ — Audit log hash chain Phase 1 (ADR-010 Draft).
    Audit events moved from R2 NDJSON objects to a D1 table
    `audit_events` with SHA-256 hash chain over rows; case C
    (D1 source-of-truth) chosen during planning over case B
    (R2 + parallel D1 chain ledger) because the two-store
    design would have forked the chain under concurrency,
    permanently exposed cross-store consistency hazards, and
    forced N+1 reads on every verifier and admin search. R2
    `AUDIT` binding removed entirely from `wrangler.toml`; no
    backward-compat code left in the repo. New schema
    migration `0008_audit_chain.sql` introduces the table,
    three indexes (`(ts)`, `(kind, ts)`, partial
    `(subject) WHERE NOT NULL`), and a genesis row at `seq=1`.
    `cesauth_core::audit::chain` provides pure hash
    calculation; `cesauth_core::ports::audit::AuditEventRepository`
    is the trait; in-memory adapter and D1 adapter implement
    it. Worker `audit::write` rewritten internally (signature
    unchanged, all 90 call sites work). Admin search rewritten
    to D1 SELECT; `r2_metrics` removed in favor of
    `row_count.audit_events`. `/__dev/audit` rewritten.
    Documentation: ADR-010 Draft, new operator chapter
    `audit-log-hash-chain.md`, R2 audit references purged
    across deployment docs. Project-status framing softened
    across all docs (removed "pre-1.0" / "production-ready"
    claims) per user instruction during planning. 678 → 717
    tests (+39: 25 chain-hash tests in core, 14 in-memory
    repository tests in adapter-test). No verification cron
    yet — that is Phase 2.
  - **0.33.0** ✅ — Audit log hash chain Phase 2 shipped
    (ADR-010 Draft → **Accepted**). Daily cron at 04:00 UTC
    (piggybacked on the existing sweep schedule) walks the
    chain incrementally, resuming from the last checkpoint
    via the new `AuditEventRepository::fetch_after_seq`
    method (page size = 200) and verifying every link's
    payload_hash, chain_hash, and previous_hash linkage.
    New port `AuditChainCheckpointStore` with two records:
    `AuditChainCheckpoint` (resume + cross-check) and
    `AuditVerificationResult` (admin UI surface). KV adapter
    in `cesauth-adapter-cloudflare` stores them under the
    reserved `chain:` prefix in the existing `CACHE`
    namespace — no new wrangler binding, no schema migration.
    The dual-store design is the wholesale-rewrite defense:
    an attacker who compromises D1 still has to compromise
    KV synchronously to evade detection. Pure-ish verifier
    in core (`cesauth_core::audit::verifier::verify_chain`
    incremental + `verify_chain_full` operator-triggered);
    same Approach 2 pattern as v0.32.1 TOTP handlers
    (port-bound IO in scope, Env touching not). Admin UI at
    `/admin/console/audit/chain` renders status badge +
    checkpoint metadata + CSRF-guarded "verify now" button;
    cross-linked from the existing audit search page;
    six rendering tests pin status / tamper / wholesale-
    rewrite / growth-since-checkpoint / CSRF wiring. Tamper
    detection persists the failing result to KV (admin UI
    surfaces the alarm), logs at `console_error!` level, and
    does NOT advance the checkpoint — investigation gate
    before the chain advances past suspect rows. cesauth
    keeps writing audit events on tamper detection (chain is
    forensic, not runtime gating; ADR-010 §Q3). 757 → **777**
    tests (+20: 4 fetch_after_seq + 10 verifier tamper-
    detection scenarios + 6 UI rendering). Open Questions
    Q1 (checkpoint location) and Q3 (in-flight write
    behavior on tamper) closed in this release; Q2/Q4/Q5
    remain open. Rust dev-dep cycle workaround surfaced and
    documented: verifier integration tests live in
    `cesauth-adapter-test::audit_chain::tests` rather than
    `cesauth-core` itself, because dev-depending core on
    adapter-test would produce duplicate trait artifacts.
  - **0.34.0** ✅ — Refresh token reuse hardening shipped
    (ADR-011 Accepted). The structural rotation invariant
    from RFC 9700 §4.14.2 was already implemented and atomic
    since v0.4 (single-writer `RefreshTokenFamily` DO with
    a current_jti + retired_jtis ring; first reuse atomically
    revokes the family). v0.34.0 closes the **observability**
    gaps surfaced by an audit of the v0.33.0 baseline against
    the BCP §4.13 monitoring expectations. **`FamilyState`
    gains** `reused_jti` / `reused_at` / `reuse_was_retired`
    — all `#[serde(default)]` so existing DO storage records
    deserialize unchanged (no migration). **`RotateOutcome::
    ReusedAndRevoked` carries forensic payload** so the
    service layer doesn't need to peek the family again.
    **New `CoreError::RefreshTokenReuse` variant** distinct
    from `InvalidGrant`; service layer `rotate_refresh`
    dispatches by outcome. **Same wire response** for both
    error variants (`error: "invalid_grant"`, HTTP 400) —
    distinguishing externally would let attackers probe
    family state via error-code differentiation, the BCP-
    flagged side channel. The `(code, status)` decision is
    extracted as `oauth_error_code_status` so wire-equivalence
    can be unit-tested without constructing a wasm-backed
    `worker::Response`. **New audit event
    `EventKind::RefreshTokenReuseDetected`** with JSON payload
    `{family_id, client_id, presented_jti, was_retired}`;
    family_id decoded via audit-only lossy decoder so audit
    writes don't fail-close on malformed tokens.
    **`reuse_was_retired`** distinguishes recognized-retired
    jti (= real leaked token, classic case) from unknown jti
    (= forged or shotgun); operators can prioritize alerts on
    the higher-signal subcase. **Schema unchanged** from
    v0.33.0 (still SCHEMA_VERSION 8). **No DO migration.**
    **Wire format unchanged** for OAuth clients. 777 → **783**
    tests (+6: 3 forensic-field tests in adapter-test, 3
    error-mapper wire-equivalence tests in worker). ADR-011
    documents the audit findings + design + 3 deferred items
    (per-family rate limiting at `/token` — **resolved in
    v0.37.0**, user notification on reuse, tenant admin
    aggregate view).
  - **0.35.0** ✅ — Session management hardening shipped
    (ADR-012 Accepted). v0.34.x baseline audited against
    BCP guidance; five gaps closed: idle timeout enforcement
    (default 30 min, `SESSION_IDLE_TIMEOUT_SECS` env, 0
    disables), `me::auth::resolve_or_redirect` switched
    from `status()` to `touch()` (the load-bearing change —
    without it the new gates would be dormant; this also
    fixes a structural bug where `last_seen_at` was never
    advancing past `created_at` in v0.34.x), `SessionStatus`
    gains `IdleExpired` / `AbsoluteExpired` variants
    populated atomically with the DO state mutation,
    `ActiveSessionStore::list_for_user` port method backed
    by a new D1 `user_sessions` index (SCHEMA_VERSION 8 →
    9, migration 0009; per-session DO remains source of
    truth, D1 row is denormalized index for the user-facing
    list page), `/me/security/sessions` page renders one
    card per active session with auth method label /
    timestamps / client_id / shortened session id and a
    "取り消す" button per non-current row, current session
    shows "この端末" badge with disabled button (revoking
    your own session would surprise the user — the explicit
    logout flow is the right path), `POST /me/security/
    sessions/:session_id/revoke` handler with CSRF guard +
    ownership check (refuses revoke of another user's
    session via 403, defense in depth), four new audit
    event kinds: `SessionRevokedByUser`,
    `SessionRevokedByAdmin`, `SessionIdleTimeout`,
    `SessionAbsoluteTimeout`. Legacy `SessionRevoked` kind
    retained for backward-compatibility with v0.4-v0.34.x
    audit chain rows. **Session-id rotation on login** was
    already correct in v0.34.x via `complete_auth_post_gate`
    minting `Uuid::new_v4` per successful auth — preserved
    unchanged. **"New device" notification deferred** —
    requires general transactional email infrastructure
    cesauth doesn't yet have; would entangle two changes;
    documented in ADR-012 §"Considered alternatives". 783 →
    **801** tests (+18: 11 timeout/list tests in adapter-test,
    7 sessions_page rendering tests in ui). **Schema
    migration required**: operators must run `wrangler d1
    migrations apply` before serving v0.35.0 traffic.
    Without the migration `start()` fails on D1 INSERT and
    new sessions can't be created (existing sessions
    continue working through touch/revoke).

  After all of this — security track complete plus the
  UX iteration — the schedule reverts to the feature
  track (RFC 7662 Token Introspection, etc.).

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

- **Tenancy-service HTTP routes (shipped in 0.7.0).** The
  `/api/v1/...` surface ships JSON CRUD for tenants, organizations,
  groups, memberships, role assignments, and subscriptions. Plan-
  quota enforcement (max_users / max_organizations / max_groups)
  runs on org-create and group-create paths. The remaining design
  question — admin bearer vs session cookie for the tenant-scoped
  console — is now scoped to the v0.8.0 admin console, since the
  0.7.0 surface uses the existing 0.3.x admin-bearer model
  exclusively. The `check_permission` integration is also still
  pending: 0.7.0 routes go through `ensure_role_allows` (admin-side
  capability) because admin tokens have no `users` row to feed into
  `check_permission`. The two converge in 0.8.0+ when user-as-bearer
  arrives.

- **Read-only SaaS console (shipped in 0.8.0).** The
  `/admin/saas/*` HTML surface gives cesauth's operator staff a
  navigable view of tenancy state — tenants, organizations,
  members, subscriptions, role assignments — without having to
  curl the JSON API. Five pages, all read-only by design;
  mutations remain on `/api/v1/...`. The footer carries an
  explicit "read-only" marker so operators don't mistake this
  surface for the writable v0.9.0 follow-up.

- **SaaS console mutation forms (shipped in 0.9.0).** Wraps the
  v0.7.0 JSON API in HTML forms following a risk-graded preview/
  confirm pattern: one-click submit for additive operations
  (creates), v0.4.0-style preview/confirm for destructive ones
  (status changes, group deletes, plan changes). Eight forms ship:
  tenant create / set-status, organization create / set-status,
  group create / delete, subscription set-plan / set-status.
  Affordance buttons gate on `Role::can_manage_tenancy()` so
  ReadOnly operators don't see broken-link buttons. Auth caveat:
  forms POST same-origin and the bearer rides on the
  `Authorization` header — operators must use a tool that sets
  the header (curl, browser extension, or the future cookie-auth
  path).

- **Membership / role-assignment forms (shipped in 0.10.0).** The
  HTML console reaches feature parity with the v0.7.0 JSON API:
  three flavors of membership add (one-click submit) and remove
  (one-step confirm), plus role-assignment grant (full Scope
  picker) and revoke (one-step confirm). Reachable from the
  affordance buttons on tenant detail, organization detail, and
  user role-assignments pages. Operations+ only — ReadOnly
  continues to see the read pages with no mutation buttons.

- **Tenant-scoped admin surface — design settled (0.11.0).** The
  three open design questions from the v0.10.0 deferred list have
  been answered as ADRs at `docs/src/expert/adr/`:
  - **ADR-001**: path-based URLs (`/admin/t/<slug>/...`).
    Single cert, single origin, tenant identity visible.
  - **ADR-002**: user-as-bearer extends `admin_tokens` with an
    optional `user_id` column. `Authorization: Bearer` stays as
    the wire format. No new CSRF surface; no new cryptographic
    key.
  - **ADR-003**: complete URL-prefix separation between
    `/admin/saas/*` (system-admin) and `/admin/t/<slug>/*`
    (tenant-admin). No mode switch. Tenant-boundary leakage is
    structurally impossible.

  The 0.11.0 release shipped the foundation reflecting these
  decisions: migration `0005`, the `AdminPrincipal::user_id`
  field, the `is_system_admin()` helper, and Cloudflare D1
  adapters that read the new column. No UI yet — the surface
  implementation lands in 0.13.0.

- **Project-hygiene release with naming-debt cleanup (shipped in
  0.12.0).** Two threads landed together:
  - **Metadata** — author / license / repository now match
    reality (`nabbisen`,
    `https://github.com/nabbisen/cesauth`). Project framing
    language tightened: "Commercial SaaS" / "商用 SaaS" replaced
    with "tenancy service" or equivalent functional
    descriptions across docs and comments. `.github/` gains
    `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1),
    `CONTRIBUTING.md`, and four `ISSUE_TEMPLATE/*` files.
  - **Naming-debt cleanup** — the `saas/` module path under
    both `crates/ui/` and `crates/worker/src/routes/admin/`,
    the `/admin/saas/*` URL prefix, the `SaasTab` public type,
    and the `via=saas-console` audit reason marker have all
    been renamed to `tenancy_console` / `/admin/tenancy/*` /
    `TenancyConsoleTab` / `via=tenancy-console`. Operator-
    visible — bookmarks and scripts targeting the old prefix
    need updating. No compatibility-redirect routes were
    added; the SemVer caveat documented in the policy section
    permits the hard rename.

- **Buffer / follow-up release (shipped in 0.12.1).** Reserved
  as a placeholder slot for any issues the 0.12.0 rename would
  surface in real-world use. The shippable content turned out
  to be two small but worthwhile threads:
  - **Stale-narrative cleanup** — three docstrings carried
    forward-references and historical claims that the 0.12.0
    rename and intervening release-slot reshuffles
    invalidated. Fixed in `crates/ui/src/tenancy_console.rs`
    (the false "URL prefix preserved" claim and the wrong
    "since v0.18.0" marker) and
    `crates/core/src/tenancy/types.rs` (`AccountType::Anonymous`
    forward-ref to 0.18.0 → 0.14.0; `ExternalFederatedUser`
    forward-ref to 0.18.0 → unscheduled).
  - **Dependency audit** — manual review of every direct
    workspace dependency. No bumps. `getrandom 0.2` and
    `rand_core 0.6` are intentionally pinned at the older
    line for wasm32-unknown-unknown + Cloudflare Workers
    integration; bumping is gated on the workers-rs
    ecosystem aligning on the corresponding 0.3 / 0.9 lines.
    Every other direct dep is current.

- **Tenant-scoped admin surface — read pages shipped (0.13.0).**
  The 0.11.0 foundation lands as a working surface. Six read
  pages under `/admin/t/<slug>/...` (overview, organizations,
  organization detail, users, role assignments, subscription),
  a per-route auth gate that enforces ADR-003's three
  invariants (principal is user-bound, slug resolves, user
  belongs to the slug's tenant), and `check_permission`
  integration via a new `gate::check_read` helper that wraps
  the spec §9.2 scope-walk for the worker layer. New port
  methods: `AdminTokenRepository::create_user_bound` (mints
  tokens with `admin_tokens.user_id` populated) and
  `UserRepository::list_by_tenant` (powering the tenant-scoped
  users page). 245 tests passing (+26): 9 in
  `core::tenant_admin::tests` for the gate, 4 in
  `adapter-test` for `create_user_bound`, 13 in
  `ui::tenant_admin::tests` for chrome and per-page rendering.
  Read pages only — mutation forms in 0.14.0 mirror the
  v0.8.0 → v0.9.0 split for the system-admin surface.

- **Tenant-scoped high-risk mutations + token-mint UI
  (shipped in 0.14.0).** Six tenant-scoped form pairs at
  `/admin/t/<slug>/...` (organization create + status,
  group create + delete, role-assignment grant + revoke), plus
  one system-admin form pair at
  `/admin/tenancy/users/:uid/tokens/new` exposing
  `AdminTokenRepository::create_user_bound`. Each handler
  composes the v0.13.0 gate (`auth::resolve_or_respond` →
  `gate::resolve_or_respond` → `gate::check_action`) with the
  appropriate write permission slug; preview/confirm gating on
  the `confirm` form field; audit emission with
  `via=tenant-admin,tenant=<id>` to distinguish from
  `via=tenancy-console`. Defense-in-depth invariants enforced
  per-handler:
  - `organization_set_status`: re-verifies
    `org.tenant_id == ctx_ta.tenant.id`.
  - `group_delete`: walks `GroupParent` to verify either
    `group.tenant_id` or the parent organization's tenant_id.
  - `role_assignment_grant`: rejects `Scope::System` outright
    (per ADR-003), forces tenant scope's scope_id to the
    current tenant, and `verify_scope_in_tenant` walks
    storage to confirm Organization / Group / User scopes
    belong to this tenant before granting.
  - `role_assignment_revoke`: re-verifies the assignment's
    user belongs to this tenant.

  The `gate::check_read` from 0.13.0 is now a thin wrapper
  around a more general `gate::check_action(permission, scope, ctx)`
  that accepts an explicit `ScopeRef` (mutations need narrower
  scopes than reads). 257 tests pass (+12), zero warnings.

- **Tenant-scoped additive mutations + affordance gating
  (shipped in 0.15.0).** Six membership form pairs at
  `/admin/t/<slug>/...` (`memberships/`,
  `organizations/<oid>/memberships/`, `groups/<gid>/memberships/`
  — each with new + delete flavors). Two new permission slugs
  added to fill the symmetry gap: `TENANT_MEMBER_ADD` and
  `TENANT_MEMBER_REMOVE`. Defense-in-depth: target user_id is
  verified to belong to the current tenant before any add
  proceeds.

  Affordance gating: every read page and form page now renders
  mutation links/buttons only when the current user holds the
  relevant permission at tenant scope. Implementation:
  - **`check_permissions_batch`** new in
    `cesauth_core::authz::service` — evaluates N (permission,
    scope) queries with one `list_for_user` call + cached role
    lookups. The scope-walk is in-memory; the cost is one D1
    round-trip total, not N.
  - **`Affordances` struct** in `cesauth_ui::tenant_admin` —
    twelve boolean flags. `Default` is all-false (the safe
    default); `all_allowed()` is provided for tests.
  - **`gate::build_affordances`** in worker — issues the batch
    check and maps results to the struct.
  - Each read/form template now takes `&Affordances` and emits
    HTML conditionally for "+ New organization", "Change
    status", "+ New group", "delete", "+ Add member",
    "+ Grant role", "revoke", etc.

  The route handlers behind each affordance still re-check on
  submit (defense in depth). The affordance gate is the
  operator's first signal — clicking what they can't do already
  returned 403 since v0.13.0, but they shouldn't have to find out
  by clicking. 276 tests pass (+19), zero warnings.

  This release brings the tenant-scoped surface to feature
  parity with what the system-admin tenancy console reached at
  v0.10.0.

- **Anonymous trial → human user promotion — design + foundation
  (shipped in 0.16.0).** ADR-004 settles the five design
  questions (provenance / token issuance / retention / conversion
  ceremony / audit trail). Foundation in this release:
  - **Migration `0006_anonymous.sql`** — `anonymous_sessions`
    table with `token_hash` PK, FK CASCADEs to `users` and
    `tenants`, indexes for the retention sweep and per-user
    revocation paths.
  - **`cesauth_core::anonymous`** — `AnonymousSession` value
    type with `is_expired()` (boundary inclusive — pinned by
    test), `AnonymousSessionRepository` port (4 methods),
    `ANONYMOUS_TOKEN_TTL_SECONDS` (24h) and
    `ANONYMOUS_USER_RETENTION_SECONDS` (7d) constants.
  - **In-memory adapter** in `cesauth-adapter-test`, **D1
    adapter** in `cesauth-adapter-cloudflare` — both behind
    the same trait; the adapter test that runs both will
    catch divergence early in 0.17.0.
  - **`EventKind`** gains `AnonymousCreated`,
    `AnonymousExpired`, `AnonymousPromoted` so v0.17.0's
    emit calls don't force an audit-schema bump on the
    downstream side.

  286 tests pass (+10 over v0.15.1); zero warnings. The
  HTTP surface and existing audit kinds are untouched —
  this is a pure additive release. ADR-004 is in `Draft`
  status until v0.17.0 ships the routes that exercise it.

- **Anonymous trial — HTTP routes (shipped in 0.17.0).**
  ADR-004 graduates from `Draft` to `Accepted`. Two routes
  land:
  - `POST /api/v1/anonymous/begin` — unauthenticated (per-IP
    rate limit only). Mints fresh `users` row +
    `anonymous_sessions` row, returns plaintext bearer once.
    Strict rate limit: 20 over 5 minutes per IP, with
    Turnstile-style escalation at 10. The 7-day daily
    retention sweep (0.6.05) is the second line of defense.
  - `POST /api/v1/anonymous/promote` — anonymous-bearer
    authenticated. Two-step body shape (no `code` =
    issue-OTP step; with `code` = verify-OTP+apply step)
    distinguishes phases under one URL. Magic Link
    infrastructure reused unchanged. UPDATEs the user row
    in place (preserving `User.id`); revokes the anonymous
    bearer at promotion time. Email collisions return a
    distinguishable error (`email_already_registered`) so
    the client can render the right guidance vs OTP-failure.

  Defense-in-depth invariants pinned by adapter-level tests:
  revoke-before-update fail-safe ordering, per-user revoke
  isolation, idempotent double-promote (the racy second
  submit's revoke returns `Ok(0)`, then the route's
  `account_type == Anonymous` re-check refuses with
  `not_anonymous`). 289 tests pass (+3 over v0.16.0);
  zero warnings.

- **Anonymous trial — daily retention sweep (shipped in 0.18.0).**
  ADR-004 Phase 3, the final piece. The flow is now
  feature-complete. New `[triggers]` block in `wrangler.toml`
  (operator-visible config change — first cron trigger in
  cesauth) fires the new `#[event(scheduled)]` handler at
  04:00 UTC daily. The sweep handler runs:
  ```sql
  SELECT id, ... FROM users
   WHERE account_type='anonymous' AND email IS NULL
     AND created_at < ?  -- now - 7d
  ```
  emits one `AnonymousExpired` audit event per row, then
  deletes the row (FK CASCADEs clean up
  `anonymous_sessions`, memberships, role assignments).
  Best-effort failure semantics: per-row failures log `Warn`
  and continue; the next day's sweep retries the survivors.

  **Operator-visible**: cron invocation history in the
  Cloudflare dashboard, `wrangler tail` for live streaming,
  one `Info` summary line per sweep:
  `"anonymous sweep complete: X/Y rows deleted"`. Operator
  runbook gains "Verifying the anonymous-trial retention sweep
  ran" with a residual-count diagnostic query.

  Schema additions: `UserRepository::list_anonymous_expired`
  and `delete_by_id` port methods; in-memory + D1 adapters;
  `EventKind::AnonymousExpired` was pre-added in 0.16.0. 294
  tests pass (+5 over v0.17.0); zero warnings.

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

- **OAuth 2.0 Token Introspection (RFC 7662).** `POST /introspect`.
  RFC 7009 (`/revoke`) shipped with the OIDC core; the
  introspection counterpart is the gap. RPs that want to
  validate opaque access tokens stateful-style (instead of
  parsing JWTs themselves) need this. Implementation lifts
  the existing `ActiveSessionStore::status` lookup and wraps
  it in the RFC 7662 response shape (`active`, `client_id`,
  `username`, `exp`, etc.) gated on client authentication.
  The discovery doc gains an `introspection_endpoint`
  declaration. Estimated scope: ~150 lines + tests.

- ✅ **Property-based tests (`proptest`)** — shipped in v0.51.1 (RFC 003). ~~for round-trip and
  matcher invariants.** Two surfaces benefit most:
  1. **Crypto round-trips**: `EncodingKey::from_ed_pem` →
     `DecodingKey::from_ed_der` → JWT sign → JWT verify →
     equal claims; magic-link token gen → verify →
     equal subject. Pure-deterministic, well-defined
     invariants — proptest catches the pathological inputs
     that example-based tests don't reach.
  2. **`redirect_uri` matcher**: OAuth's redirect-URI
     matching is historically the most bug-prone piece of
     a provider (open-redirect via prefix-match, port
     stripping, percent-encoding, IDN). proptest can
     generate adversarial URI pairs and assert the match
     decision matches the spec.

  Modest dep cost (proptest is dev-dep only). Target slot:
  any maintenance window.

- ✅ **`cargo fuzz` for the JWT parser surface** — shipped in v0.51.2 (RFC 005). cesauth
  receives potentially adversarial JWTs on every
  `Authorization: Bearer ...` request. The `jsonwebtoken`
  crate itself is upstream-fuzzed, but cesauth's wrappers
  (`jwt::signer.rs` PEM/DER parsing, claim extraction
  helpers) are independent code paths. Fuzz them for panics,
  OOM, and DoS. Layer-1 setup (single fuzz target,
  GitHub Actions one-shot run) is cheap; long-term continuous
  fuzzing is parked under "Later" for now. Note: CIDR
  parser is **not** a fuzz target — cesauth has no IP
  allowlist code path (Cloudflare dashboard handles
  IP-level controls). Config parser is `Config::from_env`
  reading discrete env vars, surface too small to fuzz
  productively.

- ✅ **WebAuthn error → typed client responses** — shipped in v0.51.1 (RFC 004). ~~The current
  `CoreError::WebAuthn(&'static str)` carries diagnostic
  strings (`"rpIdHash mismatch"`, `"signature invalid"`,
  etc.) that surface only in server-side logs. The HTTP
  response shape collapses them into a generic 400. Client
  UX would benefit from a small `WebAuthnErrorKind` enum
  exposed in the JSON body — distinguishing "wrong
  authenticator", "user cancelled", "credential not
  registered", "RP id mismatch (likely subdomain
  misconfiguration)" so RPs can render specific guidance.
  Server-side strings stay as today (the typed variant is
  the *category*, the string is the *detail*).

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

- **`cargo audit` integration (shipped in 0.15.1).** Three
  layers landed at once:
  1. **Initial sweep**: ran against the rustsec/advisory-db
     `main` checkout on 2026-04-28. One finding —
     RUSTSEC-2023-0071 in `rsa 0.9.10` (Marvin Attack timing
     side-channel), pulled in transitively by `jsonwebtoken`'s
     `rust_crypto` feature. cesauth never exercised the RSA
     path (EdDSA-only), but the dep would have shipped in the
     workspace lock anyway. Fixed by narrowing `jsonwebtoken`
     features from blanket `rust_crypto` to explicit
     `ed25519-dalek` + `rand`. Post-fix sweep clean; dep count
     186 → 176.
  2. **`.github/workflows/audit.yml`** using
     `rustsec/audit-check@v2.0.0`. Triggers: push, PR,
     weekly cron (Mondays 06:00 UTC), manual dispatch.
     New advisories fail the workflow.
  3. **Operator documentation**: `docs/src/deployment/production.md`
     gains a "Step 7 — Verify dependencies" pre-deploy
     check; the operator runbook in
     `docs/src/expert/tenancy.md` documents the same command
     under "Verifying dependencies before an upgrade".

  Layer 4 (Makefile / xtask wrapper) is **not planned** —
  the cost-vs-value isn't there for a workspace with no
  Makefile today.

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

- ✅ **`oidc_clients.client_secret_hash` documentation drift** — resolved in v0.51.0 (RFC 002).
  ~~The schema comment in `migrations/0001_initial.sql` describes
  `client_secret_hash` as "argon2id(secret) or NULL", but no
  Argon2 implementation exists~~ in cesauth as of v0.26.0 — the
  hashing path for client_secret falls back to whatever the
  adapter does, which currently is plaintext comparison or
  unimplemented. (Discovered during the v0.26.0 TOTP work.)
  Two paths to resolve: either implement Argon2id hashing of
  client_secret on write + verify on read (matches the schema
  comment, adds a real password-stretching dependency for the
  one input type that's user-chosen), OR relax the schema
  comment to "SHA-256(secret) or NULL" and route client_secret
  through the same hashing path as admin_tokens (matches what
  cesauth actually does for similar bearer secrets). The
  former is more rigorous; the latter is more honest. Either
  is fine; the current state — schema lying — is not.

- ✅ **OIDC `id_token` issuance** — shipped v0.54.0 (RFC 001, ADR-008).
  cesauth now fully implements OIDC Core §3.1.2.2.
  Discovery doc restored to OIDC posture.
  See `docs/src/expert/adr/008-id-token-issuance.md`.
  Closes the OIDC compliance gap surfaced by the v0.25.0 email
  verification audit: `exchange_code` and `rotate_refresh`
  currently return `id_token: null`, and the discovery doc was
  honestly reset to RFC 8414 OAuth 2.0 metadata until id_token
  ships. Implementation requires:
  - `UserRepository` injected into `cesauth_core::service::token`
    (generic-parameter addition).
  - `auth_time` plumbed through `Challenge::AuthCode` and
    `RefreshTokenFamily` DO state.
  - `build_id_token_claims` pure function with scope-driven
    population (`email`/`email_verified` iff `email` scope;
    `name` iff `profile` scope).
  - Discovery doc restored to OIDC Discovery 1.0 shape with
    `claims_supported` field added.
  - End-to-end test: authorize → token exchange → id_token
    decoded and claims verified.
  - 8 v0.25.0 discovery shape tests inverted/extended to OIDC
    posture.

  **Scheduled when**: TOTP track (v0.26.0 - v0.30.0) is now
  complete. The schedule continues with the UI/UX iteration
  (v0.31.0) and the audit-log-hash-chain track (v0.32.0+)
  before the feature track resumes. Likely v0.36.0 or later.
  Not blocking 1.0 unless a deployment requires OIDC compliance
  for an identity-federation integration. The audit doc and
  ADR-008 keep the design ready for whoever picks it up.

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
