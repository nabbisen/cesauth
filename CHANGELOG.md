# Changelog

All notable changes to cesauth will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

cesauth is in active development. The public surface — endpoints,
`wrangler.toml` variable names, secret names, D1 schema, and
`core::ports` traits — may change between minor versions. Breaking
changes will always be called out here.

---

## Older releases

**v0.106.x and earlier are in [`docs/changelog-archive/`](docs/changelog-archive/README.md)**,
split by minor range and never edited after creation. This file holds
**0.107 and later** — the 0.102–0.106 split at the 0.111.0 cut took it
from 78,024 B to 41,880 B; the 0.93–0.101 split at the 0.107.0 cut (RFC 028
slice B) took it from 99,916 B to 40,081 B. **No size is quoted here any
more, on purpose**: this paragraph is inside the file it would be
measuring, so every figure written here was stale by the time the same
commit finished — twice in two cuts. `scripts/drift-scan.sh`'s
changelog-budget line prints the live byte count, its percentage of the
81,920-byte budget and the remaining headroom on **every run**, and that
is the only authority for this file's size. See the archive README's own dated note for the split's own byte
reconciliation, computed against the pre-rewrite size.

**The budget is now gated**, not just stated here: `scripts/drift-scan.sh`'s
changelog-budget section fails the moment this file exceeds 81,920 B
(80 KB), naming `scripts/changelog-archive-split.sh` as the remedy. Before
this cut the only thing reading the budget was that split script's own
guard, which only ran when a human ran it by hand — RFC 028 Step 5
specified a CI-shaped check as runnable bash and it had never been built.
At this cut's entry sizes (0.106.0 alone was 10.8 KB), the headroom above
is roughly six releases, not a fixed number of cuts — the gate will fire
again, and when it does, `scripts/changelog-archive-split.sh` is the tool
to run, not a hand-split.

**Correction, 2026-11-07, at the 0.92.6 cut: there was never a conflict between
two rules, and the previous note here was wrong twice.** It said RFC 028's
five-minor rule and its ~80 KB rule were "in open conflict" and that "the byte
rule has a script behind it … so the enforced rule won." Measuring both claims
found neither holds:

- **The five was derived from the budget, not asserted beside it.** RFC 028
  Requirement 1 reads *"the most recent ~5 minor versions (a number large enough
  to cover most 'what shipped recently' queries, **small enough to keep the file
  under ~80 KB**)"* — the byte budget is given as the *reason for* the five. One
  rule, one derived estimate. The estimate went stale because its input moved:
  **releases per minor rose from 1.0–1.17 (v0.31–v0.49) to 2.90 (v0.70–v0.79) to
  4.00 (v0.89–v0.92)**. "Five minors" meant ~5 entries when written and ~20 now.
- **Entry size was the wrong variable, and it has been falling, not rising.**
  Mean bytes per entry by archive file: 9,316 (0.31–0.40) → 3,302 (0.70–0.79) →
  2,644 (0.85–0.87) → 2,150 (0.88). The previous note blamed entry length and
  reported trying shorter entries; the cadence was doing the work.
- **Neither rule is enforced.** `git grep` for the budget across `scripts/`,
  `.github/workflows/` and `Makefile` finds it in exactly one place:
  `scripts/changelog-archive-split.sh`'s own guard, which only runs when a human
  runs the script. **RFC 028 Step 5 specified a CI budget check as runnable bash
  and it was never built** — the RFC's own header says so. The byte rule did not
  win by being enforced; it won by being noticed at a cut.

**The 0.95.0 cut archives 0.92** (eight entries) to
[`CHANGELOG-0.92-to-0.92.md`](docs/changelog-archive/CHANGELOG-0.92-to-0.92.md),
taking the root from 74,482 B to **30,034 B** — reconciled: 44,448 B left the
root, 44,443 B landed in the archive, and the 5-byte difference is the `---`
separator the archive replaces with its own header. **Split to a floor, not to
just under the ceiling**: headroom goes from 7,438 B — one entry from breaching
— to **51,886 B**. The 0.93.0 cut archived 0.90–0.91 the same way, and 0.92.6
archived 0.89.

Direction for the rule itself was in RFC 028's 2026-11-07 note: delete the
derived "~5 minor versions" figure, and build the gate Step 5 already
specified. **Both done at the 0.107.0 cut** — Requirement 1's figure is
deleted with an amendment line in the RFC itself, and the gate above is
that build. **That note's §4 also records that RFC 028's diagnosis of
`ROADMAP.md` is wrong** — `## Planned (0.x)` is 93.3% of that file while
`## Shipped`, the section Step 3 says to archive, is 3.3%. `ROADMAP.md`
itself gets no gate this cut — D2 of the RFC 028 slice B handoff says
why, and `ROADMAP.md` carries its own dated row recording its size
(414,711 B, 10.1× its own ~40 KB budget) instead.

---

## [0.111.0] - 2026-12-08

**Minor** — three advisories close, a fourth gets a mitigation whose first
justification was wrong and is now right, Ed25519 gains the published test
vectors it never had, and the CHANGELOG splits. Two slices, two review rounds,
and one correction that reverses the premise the cut was scoped on.

**On the level, which the architect got wrong at dispatch.** Both handoffs
argued **patch**, and by the content test in `contributing.md` that argument is
sound: everything here is a fix, a test, a build-config pin or housekeeping, and
nothing is newly possible that was not. But the rubric binds the number to the
word — a patch is `X.Y.Z+1`, so arguing patch meant cutting **0.110.1**, and
every artifact from the scope document onward said **0.111.0**, which is
`X.Y+1.0`. The number is what was scoped, dispatched and authorized, so the
release is a **minor** and the patch argument fails on its own terms rather than
on its content. Recorded here because a level argued at dispatch is supposed to
be challengeable by review, and this one was wrong in a way review did not catch
either — the gate that would have caught it only validates *patch* claims, and
this release never presented itself to that gate as one.

### Security — three advisories close by version, one by backend

`cargo deny` was red on the `0.110.0` tip for seven scheduled runs. Four
findings:

| advisory | crate | action |
|---|---|---|
| RUSTSEC-2026-0649 | `serde_json` 1.0.149 | **1.0.157** |
| RUSTSEC-2026-0650 | `serde_json` 1.0.149 | **1.0.157** |
| yanked | `pin-project-lite` 0.2.17 | **0.2.19** |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 | **mitigated, dated ignore** |

The two `serde_json` advisories were bumped rather than analysed: the fix is a
patch bump of a transitive crate, which costs less than establishing whether it
is reachable, so reachability was deliberately **not** studied and is not
claimed either way. One route is recorded because it changes how urgent the bump
was, not because it was tested: `POST /webauthn/authenticate/finish`
deserializes its body into a struct whose `response` field is
`serde_json::Value`, and being the login endpoint it cannot require a session —
RUSTSEC-2026-0650's stated shape, on an unauthenticated endpoint.

### Fixed — the ignore for RUSTSEC-2026-0620 rested on a false premise

The scope document for this cut asserted that host builds compiled and ran the
vulnerable AVX-512 backend, that the 1,794-test suite had therefore been
exercising it, and that `cesauth-migrate` ran it too. **All three were wrong,
and they had been written into an advisory ignore's justification** before
review caught them.

`curve25519-dalek` 4.1.3 gates the AVX-512 arm on
`#[cfg(all(curve25519_dalek_backend = "simd", nightly))]`
(`src/backend/mod.rs:49,56`), and its `build.rs` emits `nightly` only on a
nightly compiler. `rust-toolchain.toml` pins **stable 1.98.1**. So the arm was
never compiled in any ordinary build: host builds selected `simd` → **AVX-2**,
which the advisory names explicitly as unaffected. The architect's error was
quoting the runtime-dispatch block without reading the `cfg` four lines above
it.

What was genuinely exposed is the one job nobody had looked at:
`.github/workflows/fuzz.yml` installs nightly and fuzzes `cesauth-core`, so it
**is** the only build in this repository that compiles the bug — and
`.cargo/config.toml`'s pin did not reach it, because `cargo-fuzz` sets its own
`RUSTFLAGS` and an environment `RUSTFLAGS` makes Cargo ignore
`target.*.rustflags` rather than merge with it. That job now sets the pin
itself, verified from the build artifact: `rustc-cfg=nightly` and
`backend="serial"` together, the arm available and not selected.

The advisory's own severity ceiling, now recorded in both ignore files: for
`ed25519-dalek`, *"in the worst case, a valid signature under an
attacker-chosen public key would appear as invalid"* — a false reject, not
forgery and not key recovery. The pin is also the advisory's **own** documented
workaround for the 4.0.0–4.1.3 range.

### Added — Ed25519 finally has the vectors TOTP and PKCE already had

`jwt/signer.rs`'s eleven tests all sign and then verify with the same code, and
a round-trip passes even when the arithmetic is uniformly wrong. TOTP has pinned
RFC 6238 Appendix B vectors and PKCE has RFC 7636 Appendix B; **the algorithm
that signs every token this project issues had none.**

All five RFC 8032 §7.1 vectors are now pinned — TEST 1, 2, 3, **1024** (1023-byte
message) and SHA(abc) — each asserting three things: signing reproduces the
published signature byte for byte, the published signature verifies, and a
single flipped bit fails verification. 3 tests, 15 assertions, `#[cfg(test)]`,
built from raw key bytes so they test the arithmetic and not the PKCS#8 loader.
Correctness is by construction: a mistranscribed field fails rather than passes.

### Changed — host builds now compile the backend production actually runs

Independent of the advisory, the host suite compiled **AVX-2** while the
deployed Worker compiles **serial**: two different arithmetic backends for the
crypto that signs every token, with the tests vouching for one and production
running the other. `.cargo/config.toml` pins x86_64 host builds to `serial`,
scoped rather than global so it cannot reach the wasm32 target. This is the
robustness argument for the pin, and it is the one that survived review.

### Added — two gates, and one that deliberately does not fail yet

- **Backend check.** `drift-scan.sh` reads the compiled fact — the build
  script's own emitted cfg — across `target/` **and** `fuzz/target/`, covering
  three Cargo layouts, and asserts `fuzz.yml` still carries its pin on the line
  that sets it rather than anywhere in the file. When no artifact exists it says
  which of the two facts it verified and fails if neither holds. `drift-scan.yml`
  gained a `cargo check` so it is not reading an empty tree on every CI run,
  which is what it had been doing.
- **ROADMAP per-row ceiling**, 400 B, **reported and not gated**: 69 rows
  scanned, **61 over**, with the 49 short `## Shipped` one-liners named as out
  of scope. It flips to a failure in the commit that lands the condensing, not
  before — a gate that is red on arrival is worse than no gate.

### Changed — the CHANGELOG splits; the ROADMAP's volume work does not finish

CHANGELOG.md had 3,896 B of headroom and the next entry needed more than that,
so 0.102.0–0.106.0 moved to `docs/changelog-archive/CHANGELOG-0.102-to-0.106.md`
verbatim: **78,024 → 41,880 B**, reconciled byte-for-byte in that directory's
dated note.

ROADMAP.md archived both of its histories — 69 history blocks and a 129,615 B
prose release log nested inside `## Planned` that no plan had counted —
**482,377 → 109,751 B**. Re-measuring also corrected two of the architect's own
figures and withdrew a proposal to re-derive RFC 028's budget, which turned out
to be achievable after all.

**This does not complete the volume work.** ROADMAP.md is **2.7× its ~40 KB
budget** and 61 of 69 live rows exceed the per-row ceiling; condensing them is
judgement work on 69 distinct items and it rides `0.112.0`, before that
release's own entry. Both ROADMAP checks stay informational until it lands.

Six rows that scheduled already-shipped work were corrected — two of them had
said "next cut" for the `url` and `chrono` advisories that shipped in
`0.110.0`. One row is recorded as unresolved rather than guessed. Executing the
archive also found what the handoff had got wrong: the prose log was **not**
uniformly historical, and ~120 bullets had to be checked individually against
`rfcs/proposed/` and the tree to keep still-open items out of a file named
"shipped".

### Withdrawn — a claimed `deny.toml` gap that was not one

`0.111.0a`'s report flagged that RUSTSEC-2026-0543 (`chrono`) is ignored in
`.cargo/audit.toml` but not `deny.toml`, concluding `cargo deny` had been
silently exposed. It had not: `chrono` reaches this workspace only through
`worker` ← `cesauth-adapter-cloudflare`/`cesauth-backend`, both excluded by
`deny.toml`'s `[graph]`, so that advisory is not in the graph `cargo deny`
examines. The two files differ because they check different populations. The
finding is withdrawn and nothing is scheduled against it.

### Security answer

The diff touches no route handler, no migration, and nothing on the rubric's
path list except `crates/core/src/jwt.rs`, which gains two lines declaring a
`#[cfg(test)]` module. `crates/core/src/{audit,authz,session,totp,webauthn,
oidc}` and `migrations/` are untouched. **No new data flow and no new attack
surface.**

- **197 routes, 0 added, 0 removed.** No schema change, no permission added, no
  change to `compute_chain_hash`, no i18n key added or changed.
- **Three advisories close by version**; `curve25519-dalek` stays at **4.1.3**
  and is mitigated by backend selection, not upgraded. The vulnerable version
  remains in the lockfile and the ignore is dated, justified and has a named
  retirement condition: the `ed25519-dalek` 2 → 3 migration RFC.
- **The one build that compiled the vulnerable arm now does not.** Verified from
  the build artifact rather than from the workflow file.
- **No change to the Worker's arithmetic.** wasm32 selected `serial` before this
  cut and selects it after; the backend pin is x86_64-scoped and cannot reach it.
- **What this answer does not claim.** The `serde_json` advisories' exploitability
  was not tested in either direction. The `fuzz.yml` fix has **not** been
  exercised in a real GitHub Actions run — it was verified locally on the same
  nightly toolchain. Whether `ubuntu-latest` exposes `avx512ifma`+`avx512vl`,
  and so whether that compiled code ever executed, is **not** established. The
  tenancy console's six read routes still gate on authentication alone where the
  design requires an explicit `AdminAction::ViewTenancy`; unchanged by this
  release and required with the next tenancy slice.

### Gates

Host tests **1,836 / 0 / 4 across 13 `test result:` lines** — 1,797 from the
five-crate command plus 39 from the migration chain, summed programmatically.
Note the shape change: previous entries reported those two as separate figures,
so this total is not comparable to `0.110.0`'s 1,794 without adding its 39.
Route surface **197, 0 added, 0 removed**, all seven coverage figures unchanged.
`drift-scan` clean, including the new backend line at **5 build artifacts, all
"serial"**. Clippy 0 errors, `cargo deny` **ok in all four sections** with
RUSTSEC-2026-0620 ignored rather than absent, wasm32 check clean. No catalog
change — **335 arms**, as at `0.110.0`.

**Bundle, CI to CI**, measured the same way on both tips (every uploaded
module, not the first `.js`):

| commit | `Cargo.toml` | `index_bg.wasm` | `shim.js` | gzip total |
|---|---|---|---|---|
| `cdc1d58` (`0.110.0` tag) | `0.110.0` | 909,362 B | 10,699 B | 920,061 B |
| `206dab6` (`0.111.0` tag) | `0.111.0` | 909,275 B | 10,699 B | **919,974 B** |

**−87 B**, all of it in the wasm module; `shim.js` is unchanged to the byte.
**35%** of the 2,621,440 B budget. The only bundle-affecting change in this cut
is `serde_json` 1.0.149 → 1.0.157, so a security bump **shrank** the Worker.

**The code-versus-version split is missing, and that is the architect's
method error.** `0.110.0` could attribute its +990 B as +834 B of code plus
+156 B of version string because its code commit was pushed, measured by CI,
and only then followed by the release commit. This cut committed both locally
and pushed them together, and a `push` event builds only the pushed tip — so
no CI run exists for `184a0ac` at version `0.110.0`, and the split cannot be
recovered. Measuring it locally now would diff a local build against a CI
baseline, which this project has already been burned by, so the figure above
is reported as an absolute delta only. **The two-commit method requires two
pushes, not two commits** — `contributing.md`'s bundle rule says to measure at
the release commit and does not yet say that.

**CI: 15 push workflow runs, 16 check runs, every one green**, and the check-run
rule written at `0.110.0` is confirmed for the first time on a release tip:
*16 check runs from 15 workflows, plus `Security audit` when, and only when,
`rustsec/audit-check` has a finding.* There is no finding, `Security audit` is
absent, and the count is 16. The name set is byte-identical to `0.110.0`'s tip.
`audit` and `deny` both report clean — the first release tip in this sequence
where the advisory gates are green on their own merits rather than by
disposition alone.

The GitHub Release published itself from the tag push: body byte-identical to
`scripts/changelog-release-notes.sh 0.111.0` (10,759 B) plus the 142 B
provenance footer, not a draft, not a prerelease.

**The advisory tracker still says otherwise.** `rustsec/audit-check` opens an
issue per advisory and never closes one, so three of the five open issues now
describe finished work — #13 (`url`) stale since `0.110.0`, #16 and #17
(`serde_json`) closed by this release. #14 (`chrono`) and #15
(`curve25519-dalek`) are legitimately open against their dated ignores. The
dispositions are recorded; closing the issues is the owner's action, and the
rule that a cut closes the issues it resolves is rowed for `0.112.0`.

---

## [0.110.0] - 2026-11-27

**Minor** — the tenancy console's tenant list stops guessing, three audit
signals that existed in storage get readers on screen, and two standing
advisories get dispositions. Three slices, two review rounds on the views.

### Fixed — a list that says what it knows

`GET /admin/tenancy/tenants.json` called `list_active().unwrap_or_default()`,
so a **D1 outage rendered as "No tenants are registered yet."** — a
confident sentence about the deployment in place of a fact about the
request. Both call sites of that read now fail loud and log their cause;
the component's existing fetch-failure path renders instead. A value that
could be real must never stand in for a value we do not have, which is
the third application of that rule (RFC 187 D2, `0.108.0`'s formatter
clamp, now a count).

**`TenantRepository::list_active` is renamed `list_non_deleted`** — a
disclosed rename of an internal port, no SQL change. The query was always
`WHERE status != 'deleted'`, so the old name claimed that `Pending` and
`Suspended` tenants were active. One test double still contradicted the
new name and now agrees with the adapter.

**`format!("{:?}", status)` no longer reaches the screen.** `TenantStatus`
resolves through one exhaustive match — a fifth variant is a compile
error, not a blank cell — and the list regains the `Created` and `Id`
columns the superseded template had. Three more `{:?}`-into-a-view sites
exist on screens this release does not own; they are reported rather than
claimed fixed.

### Added — three signals that existed get readers

- **A refused clean walk says so.** When a later verification run finds
  the chain clean but is not allowed to clear a standing unacknowledged
  alarm, the chain-status screen says that, beside the alarm, in both
  locales — and **stops saying it the moment the alarm is acknowledged**,
  because `acknowledge` keeps the stored timestamp on purpose (it is the
  cron path's only trace) and the sentence would otherwise tell an
  operator an alarm is unacknowledged right after they acknowledged it.
- **The export cap is stated before the click**, read from the same
  `resolve_max_rows` the export route uses — one function, two callers,
  so the page's number cannot disagree with the export's behaviour even
  in principle.
- **Export filenames carry their moment and their truncation.**
  `cesauth-audit-{filter}-{moment}[-TRUNCATED].{ext}`. Two exports with
  different subjects or date ranges used to produce the same filename, so
  an archive of evidence files could not be told apart. Two exports a
  second apart with identical filters still collide — stated, not solved.

### Changed — two advisory dispositions

`url` bumped to 2.5.9 (`RUSTSEC-2026-0592`, two crates moved in the
lockfile; `Url::origin()` is called nowhere here, checked again). The
`chrono` advisory is an **unmaintained** notice, not a vulnerability, and
is ignored with its id, its class, its sole dependant, its date and a
retirement condition. `cargo deny check` and the `cargo audit` CLI were
both run, which closes `0.109.0`'s recorded tool disagreement for this
pair.

### Security answer

The diff touches six files under `crates/backend/src/routes/admin/` and
nothing else on the rubric's path list — `crates/core/src/{audit,authz,
session,jwt,totp,webauthn,oidc}` and `migrations/` are untouched.
**One new data flow, no new attack surface.**

- **`audit.json` now serves `AUDIT_EXPORT_MAX_ROWS`** to the viewer. The
  route is System-admin gated and the value is a row cap rather than a
  secret, but it is a deployment configuration value crossing to the
  client for the first time, so it is recorded as checked rather than
  assumed.
- **Two read routes changed from a quiet 200 to a 500.** An
  availability-visible change, not an authorization one; both now log
  their cause where neither did.
- **Three changes make audit evidence more legible, not less**: the
  refusal stamp gets a reader, exports carry their moment and truncation
  marker, and the cap is stated before an operator relies on the file.
- **197 routes, 0 added, 0 removed.** No migration, no schema change, no
  permission added, no change to `compute_chain_hash`.
- **Two disclosed surface-contract changes**: the export filename's new
  shape, and `audit.json`'s additive field.
- **What this answer does not claim.** The tenancy console's
  authorization was **not** reviewed and found correct. Six read routes
  there gate on authentication alone where the design requires an
  explicit `AdminAction::ViewTenancy`. It is not exploitable today — every
  valid admin role passes `ViewTenancy` by the v0.7.0 policy — and it is
  not introduced by this release; it is required with the next tenancy
  slice, so a future lower role or a changed tier fails closed.

### Gates

Host tests **1,794 / 0 / 4 across 12 `test result:` lines** — +15 over
`0.109.0`. Migration chain **39**. Route surface **197, 0 added, 0
removed**, all seven coverage figures identical to `0.109.0`'s record.
`drift-scan` clean: i18n ceiling **103 / 65 / 69** with the audit
viewer's row still pinned at **2** and the tenancy list's at **0**,
operator-console negotiation **13 / 13**, timestamp rendering **26 / 17**
(re-pinned in the same commit as the two new conforming sites), audit
column coverage **16 — 8 chain inputs / 7 cross-checked / 1 declared
uncovered**, changelog budget green. Clippy 0 errors, `cargo deny` ok in
all four sections, wasm32 checks clean. Catalog **330 → 335** arms.

**Bundle, CI to CI**, code and version bump in separate commits:

| commit | `Cargo.toml` | gzip |
|---|---|---|
| `2ccb523` (`0.109.0` tag) | `0.109.0` | 919,071 B |
| `e522ae3` (this cut's code) | `0.109.0` | 919,905 B |
| `cdc1d58` (`0.110.0` tag) | `0.110.0` | **920,061 B** |

**Code delta at the pinned version: +834 B**, absolute **+990 B**, **35%**
of the 2,621,440 B budget; the version string accounts for **+156 B**
(834 + 156 = 990, reconciled rather than reported twice).

**This confirms `0.108.0`'s attribution rather than contradicting it.**
That release paid **+12,841 B** and named the cause as widening the
shared `AuditChainStatus` and paying for a second instantiation of its
deserialization machinery. This release widens *the same type again* —
`clean_walk_refused_at` — for a whole-cut total of +834 B. The cost was
the second instantiation, not the field, which is what the named cause
predicted.

**CI: 15 push workflow runs, 16 check runs, every one green** — the
first release tip in this sequence with nothing red. `0.109.0` shipped
with two deliberate reds, both `audit.yml`; the dispositions above closed
them.

**And the check-run count corrects a fourth time, with a cause instead of
a new number.** The doctrine has been re-pinned three times (15 → 16 →
17), each time by measuring a tree that happened to have a particular
advisory state. Diffing the two release tips' check-run *names* gives a
one-line answer: they differ by exactly **`Security audit`**, the run
`rustsec/audit-check` creates through the Checks API **only when it has a
finding to report**. So the honest form is not a number but a rule —
**16 check runs from 15 workflows, plus `Security audit` when, and only
when, `cargo audit` has something to say.** `0.109.0`'s 17 was correct
for a tip with an open advisory.

---

## [0.109.0] - 2026-11-25

**Minor** — the audit log's readers now show the sealed payload instead of
the indexed columns that duplicate it, and a tag push publishes its own
GitHub Release from this file. RFC 188 Phase 2 and the release-machinery
slice, two review rounds each.

### Changed — the audit viewer, the admin search and the exports read the evidence

RFC 188 Phase 1 (`0.108.0`) made the verifier compare the seven
duplicated columns against the payload and gave the finding a reader. It
changed nothing about **what the readers read**: the audit viewer, the
admin search and both export formats still displayed the indexed
columns — the values an in-place `UPDATE` can change.

They now display the **payload's own copy**. One mapper
(`adapter-cloudflare/src/admin/audit_query.rs`) sources `subject`,
`actor`, `client` and `reason` from the sealed record; everything
downstream — the viewer's JSON, the CSR table, the CSV and the JSONL —
inherits it, because all three consume one type. `ts`, `kind` and the
sequence number keep coming from the row: they are chain inputs, already
covered.

**An unparseable payload does not fall back to the column.** A silent
fallback would restore exactly the gap Phase 1 closed, so the four
fields render a marker instead and the row is flagged.

### Added — a diverged row says so, and says what a filter still does

The viewer gains a **Divergence** column. A row whose indexed columns
disagree with its payload carries `⚠ Diverges` / `⚠ 差異あり`, labelled
for screen readers, in both locales. The mark is set by comparing **all
seven** cross-checked columns, so a row is marked even when the
disagreeing field is not one of the four on screen.

**The residual this release does not close is stated on the screen that
could otherwise mislead**: the values shown are the sealed ones, but
**filtering matches the indexed column**, so a row whose column was
changed may not appear for the value you searched. Phase 1's divergence
count on the chain-status screen is what surfaces that; this note is what
stops a clean-looking filtered result from reading as a clean audit log.

**Three states, not a flag.** `PayloadDivergence` is `clean`,
`diverges` or `payload_unreadable` — because *"marked"* and *"the payload
would not parse"* answer different operator questions, and a boolean
that means two things is an API that confuses. The distinction is carried
from the mapper to the wire rather than inferred from an absent field,
which would have been wrong for a row that diverges only on a
non-displayed column.

**Surface-contract change**: the export's appended column
(`diverges_from_payload`, added earlier in this same release) carries one
of those three words rather than a boolean. The field name stays
identical to the struct field and the viewer's JSON — one fact, one name
across surfaces.

### Added — a tag push publishes a GitHub Release, built from this file

`.github/workflows/github-release.yml` extracts the `## [X.Y.Z]` entry
from this CHANGELOG — or from `docs/changelog-archive/` for an older tag
— and publishes it as the Release body, with a line naming the signed tag
as the authority (`git verify-tag X.Y.Z`). **Not** GitHub's
`--generate-notes`: a fourth, commit-derived account of what shipped,
with no security answer and no gate figures, is the last thing this
project needs. A missing or empty entry **fails the workflow** rather
than publishing something else.

`scripts/changelog-release-notes.sh` does the extraction and is runnable
locally, with distinct exit codes for not-found, empty and duplicated
entries. Nothing is attached to the Release: this project deploys a
Worker, it does not distribute a build.

**This is the first workflow here that writes to the repository.**
`contents: write` is scoped to the single job, the triggers are the tag
push and a manual dispatch, and there is deliberately no
`pull_request` — a write-capable workflow reachable from a fork's PR is
a posture this project does not want.

`0.108.0`'s Release was published by this workflow before the cut, as its
own proof.

### Added — the release-gate manifest grew a third list

`release-gate-manifest-check.sh` queries workflow runs **by head SHA with
no event filter**, and a tag push carries the same head SHA as the
release commit it tags — so the new workflow would have been reported
`UNEXPECTED` and failed the check on the first real release. Filing it
under `not_on_release_path` would have been false: it *does* run on a
release. It gets its own `on_tag_push` list, with a reason, counted
separately, and accounted for **whether or not the tag-triggered run has
registered yet** — the branch push and the tag push race, and a gate
whose result depends on which won is not a gate.

**The check-run count on a release tip is now 17**: 14 push workflows,
one of which emits two jobs, plus the `Security audit` check run
`rustsec/audit-check` creates through the Checks API, plus the tag
push's own run.

### Fixed — the bundle question from `0.108.0`, answered with named symbols

`0.108.0` grew the CSR bundle by **+12,841 B** for a cut whose visible
surface was 11 catalog keys and one console section, and its entry
recorded that as a question rather than a cause. `bundle-size.yml` now
runs `twiggy` (pinned 0.8.0 — 0.7.0 panics on this project's wasm) on a
measurement-only build and uploads the report.

The answer: the growth concentrates in the **deserialization machinery
for the one shared type Phase 1 widened** — `AuditChainStatus`'s
frontend view and the new `ColumnDivergence` — at **12,615 B across 71
symbol rows**, with the verifier itself **definitively absent** from the
bundle (zero matches across all 10,963 rows). Stated with its unit
caveat: those are proportions inside an unstripped measurement build,
set against a delta measured in the shipped, optimized, gzipped
artifact — it says where the growth concentrates, not a byte-exact
reconciliation.

### Security answer

The diff touches `crates/core/src/admin/` and the audit export, so the
rubric's path list fires. **No new security-relevant surface**, and what
changed is *which copy of a value the readers trust* — from the indexed
column to the sealed payload — which strengthens an evidence surface
rather than widening an attack one.

- **197 routes, 0 added, 0 removed.** No migration, no schema change, no
  permission added, no change to `compute_chain_hash`.
- **One disclosed surface-contract change**: the export column's three
  words in place of a boolean, settled inside this uncut release rather
  than after it.
- **The residual, named**: `AuditSearch` still filters on the indexed
  columns, so a tampered column can hide a row from a filter. A test
  pins that behaviour so no later reader mistakes Phase 2 for having
  closed it, and the viewer says so where an operator would otherwise
  assume otherwise.
- **One advisory left open deliberately**: `RUSTSEC-2026-0592` (`url`,
  stack overflow in `Url::origin()`). `url` is a direct dependency, but
  **`Url::origin()` is called nowhere in this codebase**; whether
  `worker`, `leptos_router` or `server_fn` reaches it with
  attacker-controlled input is the open question, and the bump is
  scheduled behind that check rather than ahead of it.

### Gates

Host tests **1,779 / 0 / 4 across 12 `test result:` lines** — +10 over
`0.108.0`. Migration chain **39**. Route surface **197, 0 added, 0
removed**. `drift-scan` clean: i18n ceiling **103 / 65 / 69** with the
audit viewer's row still pinned at **2**, operator-console negotiation
**13 / 13**, timestamp rendering **24 / 15**, audit column coverage
**16 — 8 chain inputs / 7 cross-checked / 1 declared uncovered**,
changelog budget green. Clippy 0 errors, `cargo deny` ok in all four
sections, wasm32 checks clean. Catalog **325 → 330** arms.

**Bundle, CI to CI**, code and version bump in separate commits:

| commit | `Cargo.toml` | gzip |
|---|---|---|
| `c76eafc` (`0.108.0` tag) | `0.108.0` | 918,966 B |
| `ac12d5b` (this cut's code) | `0.108.0` | 919,080 B |
| `2ccb523` (`0.109.0` tag) | `0.109.0` | **919,071 B** |

**Code delta at the pinned version: +114 B**, absolute **+105 B**, **35%**
of the 2,621,440 B budget; the version string accounts for **−9 B**.

**That number is the other half of `0.108.0`'s answer.** This cut changed
a mapper, added five catalog keys and a table column, and cost **+114 B**
— against `0.108.0`'s **+12,841 B** for eleven keys and one console
section. The difference is not the number of keys: it is that `0.108.0`
widened a **shared type** (`AuditChainStatus`) and paid for a second
instantiation of its deserialization machinery, which is exactly what
this release's `twiggy` measurement found. Two cuts of similar surface
area, two orders of magnitude apart in cost, with a named cause.

**CI: 15 push workflow runs, 17 check runs, nothing pending** — the
predicted count for a release tip, measured on the first release that
has one. **Two of the seventeen are red, both from `audit.yml`, and
deliberately so**: see the security answer above.

**`cargo deny check` and `cargo audit` disagree on this tree** — the
former reports advisories ok, the latter reports RUSTSEC-2026-0592.
Both are in the gate set, and the disagreement (different advisory
sources and fetch timing) is now recorded rather than discovered again
next release.

---

## [0.108.0] - 2026-11-18

**Minor** — the audit log's indexed columns are now verified against the
payload they duplicate, and a date-formatting bug that had been wrong for
45% of all days since `0.66.0` is fixed. RFC 188 Phase 1 and RFC 111
slice C, two review rounds each.

### Fixed — every date in 2021, 2025 and 2029 rendered one day late

**Read this if you have archived an audit export.**
`cesauth_core::util::days_to_ymd` — the arithmetic behind every visible
timestamp — omitted the 1 March epoch shift that a 400/100/4-year
calendar decomposition requires. Measured over every day from 1970 to
2200: **38,381 of 84,371 days (45.5%) produced the wrong civil date.**

The pattern is whole years, not scattered edge cases:

| dates | what was shown |
|---|---|
| every day of **2021, 2025, 2029** (and 2017, 2013, 2009 …) | **one day later than the truth** |
| **31 December** of 2020, 2024, 2028 (and every leap year) | the following day |
| 31 December of 1973, 1977, 1981 … | a syntactically invalid date — **month 13** |
| 2022, 2023, 2026, 2027 | correct |

**What this did and did not affect.** The hash chain was **never**
affected: `payload_hash` and `chain_hash` cover `ts` as an integer, so
the stored record and its integrity proof were always right — only the
*rendering* was wrong. What was affected is everything a person reads:
the admin and tenancy consoles, the end-user session list, and — the one
that matters most — **the audit export (CSV and JSON), which operators
archive as evidence**. An investigation correlating an incident from an
export taken before this release read the wrong day for any row in an
affected year.

**If you are relying on an archived export, re-export it.** The
underlying rows were never wrong; the dates written into the file were.

Present since **`0.66.0`** (41 minor versions). `0.107.0` did not
introduce it — it widened the display surface from 5 formatter call sites
to 24. Recorded as **F-8** in
`docs/src/expert/security-review-2026-q4.md`.

`days_to_ymd` is now Howard Hinnant's `civil_from_days`, with the
signature unchanged and no call site touched. Its test is a **sweep**,
not an anchor: every day from 1970-01-01 to 2200-12-31 round-trips
through an independently written inverse and is asserted to be a
syntactically valid date, plus ten independently computed boundary
anchors and six named regressions from the bug's own measurement.
Review swept the fixed function against a third oracle over **2,932,897
days, to 9999-12-31** — zero mismatches.

### Added — a test rule, because of how this was missed

`docs/src/expert/contributing.md`: **a date or time test must sweep, or
cover all four positions of a leap-year group.** `0.107.0` added six
caller assertions for this formatter and every one used the same anchor,
`1_704_067_200` (2024-01-01) — a position the bug got right. One anchor
repeated across a suite is one data point.

### Added — the audit log's indexed columns are checked against their payload

RFC 188 Phase 1 closes **F-7**. `audit_events` duplicates seven payload
fields as indexed columns so admin search can run as ordinary SQL:
`subject`, `actor`, `client_id`, `ip`, `user_agent`, `reason`,
`request_id`. Chain verification read **none** of them, so an in-place
`UPDATE` of one changed what the console and the export display while
verification still reported `valid: true`.

`walk_and_verify` now parses each row's payload and compares all seven
against it. **No migration, no new hash input, no re-chaining** — the
comparison costs one JSON parse per row walked, and the data was already
in the row the verifier had fetched.

**A diverging column is not a chain break, and the release is careful
about that distinction**: `valid` stays `true`, because the chain and the
sealed payload really are intact — what diverged is an index. The finding
is reported separately, with its own count, its own list of rows, and its
own acknowledgement.

**It is sticky, and it has to be.** The checkpoint still advances past a
diverged row, so the next incremental run never looks at that row again
— "this run found nothing" is the normal case while the row is still
wrong. A clean run therefore **refuses** to clear a standing
unacknowledged finding, the same discipline RFC 184 gave the chain alarm.

### Added — the chain-status screen says which of three things it knows

`/admin/console/audit/chain` gains a column cross-check section, in both
locales: **not yet checked** (a run that predates this release), **looked
and found none**, or **N columns diverge** with the rows named. The three
states are distinct on purpose — an empty finding list from an older run
must never read as "clean". 11 new `MessageKey`s; the catalog goes
**314 → 325** arms.

The section's note states what the check does **not** reach: the admin
search, the audit viewer and the export still read the indexed columns
directly, so a tampered column can still hide a row from a filter. That
is Phase 2, not in this release.

### Changed — the acknowledgement route takes a required `class`

**Surface-contract change.** `POST /admin/console/audit/chain/acknowledge`
now requires a `class` form field, `chain` or `columns`; absent or
unknown is **400**, with no write and no audit event. There is no
default, deliberately: one control that clears two different findings is
how F-7 came about in the first place. Each class clears only its own
standing finding and writes its own audit event
(`admin_audit_column_divergence_acknowledged` is new). The console's own
forms send the field; no other caller exists.

### Added — the gate that would have caught the original gap

`scripts/drift-scan.sh` gains a schema↔verifier check: every column in
`audit_events` must be in exactly one of three buckets — a chain input, a
cross-checked column, or declared uncovered (`created_at`, which has no
payload twin by design). It derives the column set from the migrations
and the cross-checked set from the verifier's own
`CROSS_CHECKED_COLUMNS`, and fails four ways: a column in no bucket (a
new column landed with no decision — exactly how `actor` arrived in
`0.106.0`), a column in two, a declared name that has left the schema,
and the const disagreeing with the schema. All four demonstrated.

### Changed — the clamp is a decision now, in all four places

`format_unix_as_iso8601` clamps a negative timestamp to the epoch rather
than rendering a pre-1970 date. `crates/core/src/types.rs` called
negative-before-epoch *"a legitimate corner case for imported data"*
while `util.rs` claimed accuracy *"for years 2000-2099"* and never
mentioned the clamp. The formatter's doc comment, `types.rs`, `i18n.md`
and the clamp's own test now say the same thing: the clamp is deliberate,
there is no upper bound, and **an importer must fix the formatter before
it ships**, because the display would otherwise rewrite history to 1970.

### Security answer

The diff touches `crates/backend/src/routes/admin/` and
`crates/core/src/audit/`, so the rubric's path list fires. **Two findings
close and no new surface opens.**

- **F-7 closed** (Medium): the seven duplicated columns are verified
  against the payload. Detection, not prevention — the chain has never
  prevented tampering, and this adds one class of detection to it.
  Coverage is **once per walk that reaches a row**, not continuous: an
  incremental run checks the rows it walks, and a full re-verify
  re-examines everything.
- **F-8 fixed** (Medium): the date arithmetic above. Evidence
  correctness, not a vulnerability — and archived exports stay wrong
  until re-exported.
- **The residual, named**: until Phase 2 moves the readers onto the
  payload, a tampered column can make a row invisible to a filter. The
  new console section says so where an operator would otherwise assume
  the opposite.
- No route added or removed (**197**), no permission added (the new
  acknowledgement reuses `AcknowledgeTamperAlarm`), no migration, no
  schema change, no dependency change, and no change to
  `compute_chain_hash`.

### Gates

Host tests **1,769 / 0 / 4 across 12 `test result:` lines** — **+32**
over `0.107.0`. Migration chain **39**. Route surface **197, 0 added, 0
removed**. `drift-scan` clean: i18n ceiling **103 / 65 / 69**,
negotiation **13 / 13**, timestamp rendering **24 / 15**, release
reconciliation **164 tags / 162 entries**, changelog budget green, and the
new **audit column coverage: 16 columns — 8 chain inputs, 7
cross-checked, 1 declared uncovered**. Clippy 0 errors, `cargo deny` ok
in all four sections, wasm32 backend check clean. Catalog **314 → 325**
arms.

**Bundle, CI to CI**, code and version bump in separate commits:

| commit | `Cargo.toml` | gzip |
|---|---|---|
| `e7061b3` (`0.107.0` tag) | `0.107.0` | 906,075 B |
| `877be6a` (this cut's code) | `0.107.0` | 918,916 B |
| `c76eafc` (`0.108.0` tag) | `0.108.0` | **918,966 B** |

**Code delta at the pinned version: +12,841 B** — **35%** of the
2,621,440 B budget, up from 34%. Absolute at the tag **+12,891 B**; the
version string accounts for **+50 B**.

**That delta is larger than this cut's visible surface explains, and it
is recorded as a question rather than a cause.** `0.106.0` cost
**+1,516 B** for 33 catalog keys and their values in two locales; this
cut adds 11 keys (one with a long note) and a console section, and costs
**8.5×** that. The frontend links `cesauth-core` and does not call the
verifier — the only mention is a doc comment — so the likely explanation
is core-side code reaching the CSR wasm: `verifier.rs` grew 234 lines,
`payload.rs` is new with its own `serde` derive, and nine core files
gained 742 lines between them. Whether dead-code elimination is leaving
verifier or `serde_json` paths in the bundle is checkable (symbol-level
sizing, or feature-gating the verifier out of the wasm target) and is
rowed. No conclusion is drawn here from one measurement.

**CI: 14 push workflow runs, all `success`, 16 check runs, nothing
pending** — the sixteenth again being `Security audit`, the check run
`rustsec/audit-check` creates through the Checks API rather than as any
workflow's job. No scheduled workflow fired on this tip. Second
consecutive release with that composition, which is what `0.106.0`'s
correction predicted.

---

## [0.107.0] - 2026-11-18

**Minor** — two rules this project had already decided, now actually
enforced: every visible timestamp goes through the one formatter, and the
CHANGELOG's byte budget fails the build instead of being restated. RFC 111
slice A (three review rounds) and RFC 028 slice B (two), both reviewed and
closed.

### Fixed — the audit viewer printed a raw epoch under a column headed "Time (UTC)"

RFC 111 settled in v0.73.0 that **every visible timestamp is UTC ISO-8601
in the `Z` form**, produced by
`cesauth_core::util::format_unix_as_iso8601`. Its Status line has said
since then that the per-file formatters were removed. **Twenty-three
render sites disagreed**, and the three worst were:

- **`pages/operator/audit.rs`** rendered `{e.ts}` — the integer — in the
  column whose own key reads `時刻 (UTC)` / *"Time (UTC)"*, while its
  sibling screen `audit_chain.rs` formatted the same kind of value
  correctly two files away.
- **`pages/sessions.rs` and `pages/operator/clients.rs`** each carried
  their own formatter emitting `2024-01-01 00:00` — no `T`, no seconds, no
  `Z` — and `sessions.rs`'s comment claimed *"For now emit ISO-8601"*
  about a format that is not ISO-8601. The server-rendered security centre
  shows **the same session timestamps** through the canonical formatter,
  so two surfaces disagreed about one user's data.
- **Twenty more raw-epoch cells** across the `admin/`, `tenancy_console/`
  and `tenant_admin/` templates, five of them in files a live route
  renders today.

All 23 now go through the canonical formatter. Both per-file formatters
are **deleted**, not left wrapping it. **Seven stale `(unix)` column
labels** are dropped, because the value under them no longer is one.

**This is a visible change in both locales.** `/me/security/sessions`,
the OIDC client list, the audit viewer, and the tenancy/admin tables now
read `2024-01-01T00:00:00Z` where they read `2024-01-01 00:00` or a bare
integer. Timestamps remain locale-independent by RFC 111's own design.

### Added — the gate RFC 111's acceptance criteria specified and nobody built

`scripts/drift-scan.sh` gains a timestamp-rendering section that **fails
five distinct ways**: a reverted conversion, a new conforming site that
moves the pinned count, a raw timestamp-field access written as a
binding, the same written as an HTML interpolation, and a stale
exemption. It pins **24 canonical-formatter calls across 15 files** and
carries **five named exemptions**, each with its reason.

**Why five ways and not one.** RFC 111's own acceptance criteria grepped
for `OffsetDateTime::from_unix_timestamp` and `fn format_unix_local` — and
a raw `{ts}` interpolation matches **neither**. The RFC verified the
absence of two spellings and claimed the absence of a class. Two
successive drafts of this gate's matcher reproduced that same error in
miniature (one matched only a format-string shape; one treated every line
ending in `>` — i.e. every HTML render line in this codebase — as a
comparison to skip), and each was caught the same way: by planting a
regression in the shape the codebase actually writes, not the shape the
matcher was written against.

### Fixed — RFC 111's Status line, with the history it got wrong

The *"per-file legacy formatters removed"* claim now carries three facts
instead of one: it was **already false when written** (at tag `0.73.0`,
`crates/ui/src/admin/overview.rs` rendered raw epochs at three lines);
RFC 111 **did** remove the formatter it named; and the pattern **regrew
twice afterwards**, with CSR migrations at `0.79.3` and `0.92.0`. The
record now says *why a gate is needed* — the class comes back every time a
screen is rewritten — rather than implying a one-time miscount.

### Added — the CHANGELOG byte budget, gated

RFC 028 specified a CI-shaped budget check **in full, as runnable bash**,
and five enforcement notes over seven months recorded that it did not
exist. It exists now: `drift-scan.sh` fails the moment root
`CHANGELOG.md` exceeds **81,920 B** — the same KiB definition the split
script's own guard uses, so a gate and its remedy tool cannot disagree by
1,920 B — and names the remedy with the right parameter.

**The file was a quarter over budget at this cut's start** (99,916 B
against ~80 KB), so the split ran too: **v0.93–v0.101 archived**, nine
entries, **59,836 B moved byte-identically** into
`docs/changelog-archive/CHANGELOG-0.93-to-0.101.md`, root down to **~41 KB**
— half the budget, about six releases of headroom at this cut's entry
sizes.

**The split tool had three recorded defects and had never been run.** Both
previous splits were done by hand, which is exactly why the defects
survived two opportunities to be found. All three are fixed — an invalid
README-index `sed` whose failure was swallowed by `|| true`, a duplicated
*"Older releases"* block, and root-relative links breaking two levels
down — **plus a fourth that only running it could reveal**: the archive
README's *"Current releases (vX.Y.Z and newer)"* sentence, which the
script never updated and both previous splits fixed by hand without
folding the fix back.

### Changed — two stale derived figures deleted from RFC 028

Requirement 1's *"~5 minor versions"* and Step 1's *"50-100 KB range"* are
gone, each with an amendment line. The 2026-11-07 enforcement note had
already ruled the five was derived **from** the byte budget rather than
standing beside it, and that releases per minor had risen from ~1 to ~4
while the figure stayed fixed. **The rule is the byte budget; how many
minors it holds is an outcome.**

**`ROADMAP.md` is 10.4× its own ~40 KB budget and is deliberately
ungated.** Its only real remedy is condensing shipped rows to summary +
link, which RFC 028 itself calls *"judgement rather than a shell loop"* —
and a gate whose remedy is an unscoped judgement job would be red the day
it lands. `drift-scan` prints the number every run instead, and the
ROADMAP carries a row that points at that line rather than a figure which
goes stale the moment the row is edited.

### Added — one environment fact that cost an hour

`docs/src/expert/contributing.md` now records that `wrangler dev
--local`'s fetch-handler D1 binding and its bundled Local Explorer API can
resolve the same `--persist-to` directory and binding name to **two
different physical `.sqlite` files**, so rows seeded through the Explorer
API are invisible to the real route handlers. Every earlier G2 in this
programme exercised CSR shells, which is why nobody had met it before.

### Security answer

The diff touches no file under `crates/backend/src/routes/`,
`crates/core/src/{jwt,totp,webauthn,oidc,authz,session,audit}` or
`migrations/`, so the release rubric's path list does not fire. Stated
anyway, because this cut changes a surface operators read for integrity:
the audit viewer's time column now renders the same instant, in the same
form, as the chain-status screen beside it, which **strengthens** an
operator-facing surface rather than changing what any route accepts. No
route, query parameter, payload or permission moved — **197 routes, 0
added, 0 removed**, all seven coverage figures unchanged. No migration, no
schema change, no dependency change.

### Gates

Host tests **1,737 / 0 / 4 across 12 `test result:` lines** — **+5** over
`0.106.0` (six new caller tests, one obsolete test deleted with the
function it called). Migration chain **39**. Route surface **197, 0 added,
0 removed**. `drift-scan` clean: i18n ceiling **103 / 65 / 69, 0
violations**, operator-console negotiation **13 / 13**, release
reconciliation **163 tags / 162 entries, 0 unexempted** (plus `0.107.0`,
the release being cut), timestamp
rendering **24 / 15 with 5 named exemptions**, changelog budget
green — the root file at **≈ 49 KB of its 81,920 B budget**, ≈ 33 KB of
headroom. No exact byte figure is quoted here on purpose: this entry is
inside the file it would be measuring, and `drift-scan`'s own
changelog-budget line prints the live number every run. Clippy 0 errors,
`cargo deny` ok in all four sections, wasm32
backend check clean. Catalog unchanged at **314** arms — timestamps are
locale-independent, so this cut adds no `MessageKey`.

**Bundle, CI to CI**, with the code and the version bump in separate
commits — which happened naturally this cut, since the implementation
landed as its own commit before the bump:

| commit | `Cargo.toml` | gzip |
|---|---|---|
| `996cd22` (`0.106.0` tag) | `0.106.0` | 906,093 B |
| `06bf07e` (this cut's code, both slices) | `0.106.0` | 906,090 B |
| `e7061b3` (`0.107.0` tag) | `0.107.0` | **906,075 B** |

**Code delta at the pinned version: −3 B** — effectively zero, and for a
reason worth recording: this cut *removes* duplicated formatting rather
than adding copy. Twenty-three call sites gained a shared function call
while two whole per-file formatters were deleted, so the two roughly
cancel. Compare `0.106.0`'s **+1,516 B** for 33 catalog keys and their
values in two locales: copy costs bytes, conformance does not.
**Absolute at the tag: 906,075 B, −18 B** against `0.106.0`, **34%** of
the 2,621,440 B budget. **The version string accounts for −15 B.**

**CI: 14 push workflow runs, all `success`, and 16 check runs — the
sixteenth being `Security audit`, exactly the composition `0.106.0`'s
entry predicted.** No scheduled workflow fired on this tip, so this cut
is the clean case that correction described: 15 check runs from 14
workflows (`worker-build.yml` emits two jobs), plus the extra check run
`rustsec/audit-check` creates through the Checks API, which is not any
workflow's job. The wait condition remains a stable count with nothing
pending and no failures.

---

