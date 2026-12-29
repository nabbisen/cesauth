# Developer Handoff — RFC NNN, <title>

<!--
Distilled from the handoffs actually run for RFCs 125, 127 and 130. Every
section below exists because its absence caused a real problem at least once.
Delete a section only when it genuinely does not apply — and say so, rather
than leaving it silently blank.

Scope of this document vs. its neighbours:
  RFC      — what to change and why; the decision record. Authoritative.
  Handoff  — how to implement and verify it safely. Never redefines the RFC.
  Task file (.git-exclude/tasks/dev-team/) — OPTIONAL, and usually unnecessary.
             Create one ONLY when there is something this handoff genuinely
             cannot carry: cross-RFC sequencing state, or a transient tree
             condition. Prior-cycle feedback belongs in the review, not here.
             If the handoff is sufficient, hand over its path and write no
             task file — a second document that restates the first is how the
             two drift apart.
-->

**Governing RFC.** `rfcs/accepted/NNN-slug.md` (link it once NNN is real)
**Target release.** **Minor** — the default (RFC 181). Leave it at minor and
                    write nothing more.
                    **To claim a patch instead, the argument goes here** and
                    must cover BOTH: (a) every change in this release is a fix
                    or internal-only — nothing is newly possible that was not
                    before, **a new CI gate or workflow included**; and (b) no
                    caller must change anything — no removed or renamed URL, no
                    deleted or newly-required request field, no newly-required
                    header. A mix of fix and new capability is a minor.
                    **An empty patch argument is not a patch** — silence means
                    minor, and that is the safe answer by design, so leaving
                    this at minor is never the wrong call. Decided here, not at
                    the cut. See `docs/src/expert/releasing.md`
                    §Version level. Past cases of
                    getting this wrong (0.81.2, and 0.92.x six times in seven).
**Prepared by.** Architect · **Implemented by.** Mid-capability model
**Blocked on.** Nothing / <the open item, and who owns it>

---

## 1. Purpose

One paragraph. What is true after this lands that is not true now.

## 2. Why this matters

The user- or operator-visible consequence, with file:line evidence. If the
answer is "nothing visible, it is hygiene", say that plainly — an honest P3
beats an inflated P0.

## 3. Resolved decisions — do not re-open

Every question the RFC left open that the architect has since settled, with
the ruling and one line of reasoning.

**An implementer must inherit no unresolved decisions.** If something here is
still open, name it and say who owns it — do not leave it implied.

## 4. Facts already measured — do not re-derive

Where the RFC contains measurements, point at them and say "treat as measured
ground." Add: *if any of this fails to reproduce on your run, that is a
finding — report it rather than working around it.*

Omit this section when the RFC contains no measurements.

## 5. Report-and-stop gates

For work whose design depends on an unknown. Each gate states what to measure,
and that the result must be reported **before** dependent work begins.

Never pin, adopt, or commit to a value nobody has verified. RFC 029 was marked
Implemented on a measurement that had stopped being true; that is what
produced the 4,568-hunk `cargo fmt` surprise.

Omit when there is nothing to measure.

## 6. Change scope

| # | Task | Files |
|---|---|---|
| T1 | … | … |

State the order explicitly when it matters, and why. Introduce any new gate
**last**, so it lands green rather than merged red.

## 7. Explicit non-change scope

The section that prevents scope creep. Name the tempting adjacent work and the
RFC that owns it. Be specific — "do not touch `ports::repo`; that is RFC 119"
beats "stay in scope."

Carry the standing rules: no `cargo fmt`; no route-string changes.

If a prior handoff's restriction is being **lifted**, say so and bound it
exactly. RFC 130 lifted RFC 127's `crates/backend/` ban for two constants and
one comment — nothing else.

## 8. Task detail worth stating explicitly

Only the tasks where the obvious approach is wrong, or the risk is invisible.
Skip anything self-evident from §6.

Worth stating whenever it applies:

- **Silent-failure risks.** A wrong value that still compiles. `path!("/me/securty")`
  compiles perfectly; the screen 404s in production.
- **Cascade errors.** Do not batch-fix from an error list where most entries
  will vanish once the root cause is fixed. Fixing a cascade at its symptom
  site is how genuine drift gets papered over.
- **Load-bearing names or values** that must match something elsewhere.
- **A G1 key submission.** When a handoff's first report-and-stop gate (G1)
  is that a new key is needed — a map entry, a locale string, a config key, a
  cryptographic key constant — require the implementer to quote the doc
  comments on the keys already adjacent to where the new key will land, not
  just restate the new key's own purpose. A key dropped in without reading
  its neighbours' doc comments is the failure that has now recurred three
  times.

## 9. Assert machine-checkable things mechanically

Where an acceptance criterion can be checked by a command, give the command.
Anything a reviewer would otherwise eyeball is a thing a reviewer will miss.

```sh
# example: every constant resolves to a real file
```

Two assertion shapes that have now over-matched three times each — do not
reuse them:

- **"No non-test code changed" by filename** (`grep -v tests.rs`) misses
  inline `#[cfg(test)]` modules. Assert on git's hunk headers instead:
  `git diff -U0 | grep '^@@'` — every hunk should read `@@ … mod tests {`.
- **Counting `-->` lines as errors.** They appear in warnings, notes and help
  text too. Count the first `-->` *per error block*, and state the command.

## 10. Required tests and evidence

The implementer runs locally what the change touches, both scripts and the
planted failures; CI on the pushed commit is the full run
(`docs/src/expert/contributing.md`, "Using the local machine"). Name that
commit in the report. The full gate set, to pick from:

**Quote these commands literally in the handoff. Never write "the full set from
RFC NNN's §10, unchanged".** A cross-reference to a command is an invitation to
substitute one: RFC 185's gate-widening round did exactly that, running
`cargo test --workspace` instead, which is **not** a superset — it adds the
migrate and end-to-end binaries while silently dropping everything behind
`--features cesauth-frontend/csr`, including the test the previous cut had just
added. The numbers came out *larger* while covering *less*, and re-measuring the
baseline with the substituted command made both figures agree and hid the gap.
**The canonical host-test command is this one, and it is 12 `test result:`
lines:**

**Write the evidence path in full, every time: `.git-exclude/review-request/<name>-evidence/`,
never a bare `evidence/`.** A bare path is how 570 KB of logs (24 files,
two directories) landed in the tracked tree at the repository root for
0.109.0 — the handoff said `evidence/cargo-test.log` and the dev team
took it literally instead of resolving it the way every earlier round
had. `<name>` is this handoff's own slug (match the review-request
file it names in §15), substituted below, not left as a placeholder:

```sh
cargo test -p cesauth-core -p cesauth-adapter-test -p cesauth-frontend \
           -p cesauth-backend -p cesauth-adapter-cloudflare \
           --features cesauth-frontend/csr         > .git-exclude/review-request/<name>-evidence/cargo-test.log 2>&1
cargo check -p cesauth-backend --target wasm32-unknown-unknown > .git-exclude/review-request/<name>-evidence/wasm32-check.log 2>&1
cargo check -p cesauth-frontend --features csr --target wasm32-unknown-unknown > .git-exclude/review-request/<name>-evidence/csr-check.log 2>&1
cargo clippy -p cesauth-core -p cesauth-adapter-test -p cesauth-migrate-test \
             -p cesauth-frontend --all-targets -- -D clippy::correctness > .git-exclude/review-request/<name>-evidence/cargo-clippy.log 2>&1
cargo deny check   > .git-exclude/review-request/<name>-evidence/cargo-deny.log 2>&1
cargo audit        > .git-exclude/review-request/<name>-evidence/cargo-audit.log 2>&1
bash scripts/route-contracts-check.sh > .git-exclude/review-request/<name>-evidence/route-contracts.log 2>&1
bash scripts/drift-scan.sh            > .git-exclude/review-request/<name>-evidence/drift-scan.log 2>&1
```

State the expected result for each. Current baseline: **1,797 passed, 0
failed, 4 ignored** for the first command (2026-12-29).

**New or changed gate → require a fires/does-not-fire pair.** Reintroduce the
defect, capture red; restore, capture green. A gate that cannot be shown to
fail is not a gate. This has been required four times and has caught something
real every time — including a script that reported `✅ All 0 routes are
documented` on an empty input.

**An evidence log must contain the values the report asserts from it.** Stating
*"land the log"* is not enough and has now cost a round three times. RFC 185
screen 2's locale log captured real HTTP, a live CSP nonce and the full header
set — and ended each request at curl's `{ [1665 bytes data]` placeholder, so the
`<html lang>` and `<title>` values its own table claimed were nowhere in it. The
request side was specified; the response body was not. **Name the values, not
just the file**: if a report will assert X from a log, the handoff says the log
must show X.

**Evidence policy.** Every file under `.git-exclude/review-request/<name>-evidence/`
is redirected command output.
A hand-written summary line is not evidence and is rejected at review: the
v0.81.0 bundle shipped an 80-byte prose `cargo-fmt.log` asserting a clean run
that no stable `rustfmt` could have produced.

**A count or a list in prose is a measurement.** It gets the same treatment as
a byte figure: state the command that produced it. RFC 128's C1 wrote "the five
real `admin_`-prefixed kinds" where `grep -oE '"admin_[a-z_]+"' … | sort -u |
wc -l` says ten, and the two it omitted were the two the surrounding heading
was about. A presence assertion cannot catch this — it checks that each item
named exists, not that a list claiming completeness is complete. The command
is what catches it.

## 11. What must NOT be claimed

Where verification stops short of the real-world property, name the gap and
the honest wording. Build-time checks do not establish runtime behaviour: a
bundle can compile, be named correctly, be served, and still fail to mount.

Delete this section only when the tests genuinely prove the user-visible
outcome.

## 12. Prohibited shortcuts

- No `#[allow(...)]`, `#[cfg(...)]`, or feature gating to hide an error rather
  than fix it.
- No `continue-on-error: true`; no weakening a gate command until it passes.
- No merging a new gate red "to be fixed next release."
- No `cargo fmt` (house style — see `docs/src/expert/code-style.md`).
- No disabling a validator to silence its finding.

## 13. Acceptance criteria

Reference the RFC's numbered criteria rather than restating them. Name the one
or two that will be checked hardest.

If a criterion is expected to be unreachable, say so **here**, in advance —
RFC 127's criterion 3 was correctly reported unmet rather than quietly
relaxed, and that is the standard.

## 14. Known risks

From the RFC's risk table, plus anything implementation-specific.

Always include the escape hatch: **if the work turns out materially larger than
scoped, stop and report.** Re-scoping is the architect's call, not the
implementer's.

## 15. Review request

Write the package to `.git-exclude/review-request/`. It must include:

Implementation summary · changed files · any deviation from §6 · every log
from §10 · the §9 assertion output · the fires/does-not-fire pair · gate
results · what remains unverified (§11) · unresolved issues · requested review
focus.

Report the path only. The architect reads it there.
