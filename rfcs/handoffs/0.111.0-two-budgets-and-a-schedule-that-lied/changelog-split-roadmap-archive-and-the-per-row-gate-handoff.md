# Developer Handoff — 0.111.0 slice 3, the CHANGELOG split, the ROADMAP archive, and a schedule that lied

**Architect, 2026-12-08.** Target level **patch**. Base: `b591083`, tree clean.
Scope decision: `.git-exclude/reviewed/0.111.0-scope.md` §4.

---

## 1. Purpose

CHANGELOG.md has **3,896 B of headroom and the next entry needs ~7,400 B**, so the
split is arithmetic, not a plan. ROADMAP.md is **11.7× its budget**, and six of its
live rows schedule work that has already shipped.

## 2. Why this matters

The volume half is a budget. The other half is a correctness defect: a reader of
ROADMAP.md today is told that the `url` and `chrono` advisories are due "next
cut", when both shipped in 0.110.0 slice C. The project's own planning file
misinforms the next person to read it — which is the owner's "must not be
confused or misunderstand" standard, applied to us.

## 3. Resolved decisions — do not re-open

1. **Five CHANGELOG entries move** (0.102.0–0.106.0), not three or four. Measured
   in §4.1; this matches the 0.107.0 split's landing zone.
2. **Both ROADMAP histories move** — the 69 history table blocks *and* the prose
   release log at lines 313–2448. The second one is the larger of the two and has
   never been archived before. (Block and line counts in §4.2 were measured
   before the architect inserted five rows near the old `:311`; the populations
   are unchanged, the line numbers moved.)
3. **The per-row ceiling is 400 B.** 64 of 67 live blocks exceed it today, so this
   is real work; it is also achievable, which is why the number stands.
4. **RFC 028's ~40 KB ROADMAP budget is not re-derived.** An earlier plan of mine
   proposed re-deriving it on the belief that the file could not reach it. With
   both histories archived it lands at ~41,056 B ≈ 1.00×. The budget was right.
5. **The ROADMAP size check becomes a gate.** It is currently
   `ℹ️ roadmap size (not gated, D2)` at `scripts/drift-scan.sh:918-924`. Once the
   file fits, the report becomes an enforced check.

## 4. Facts already measured — do not re-derive

**4.1 CHANGELOG.** 78,024 B of 81,920 (95%). Nine entries. Per-entry bytes:
0.110.0 7,388 · 0.109.0 9,430 · 0.108.0 10,346 · 0.107.0 9,768 · 0.106.0 10,969 ·
0.105.0 6,753 · 0.104.0 5,983 · 0.103.0 7,560 · 0.102.0 4,880.
Moving the oldest five frees **36,145 B** → **41,879 B = 51%** of budget.

**4.2 ROADMAP.** 480,918 B (bytes, not characters — the file is multi-byte UTF-8
and a character count reads 475,745). `## Planned` spans lines 148–2448.
Measured by *block* — each table row plus the continuation lines beneath it:

| | blocks | bytes |
|---|---|---|
| history (struck-through or marked shipped/done/decided) | **69** | **256,389** |
| live | **67** | ~80,300 |
| prose release log, lines 313–2448 (2,135 lines) | — | **~129,615** |
| outside the Planned table (preamble, policy, out-of-scope, how-to) | — | **14,617** |

Projection: `14,617 + 26,439 (67 live blocks at ≤400 B) = 41,056 B ≈ 1.00×`.

**4.3 Rows that claim a passed slot: six found, two already corrected.** The two
worst were an immediate hazard to the other 0.111.0 slice — `:268` said "next cut"
for RUSTSEC-2026-0592 (`url`) and `:269` for RUSTSEC-2026-0543 (`chrono`), both of
which **shipped in 0.110.0 slice C**, so a developer reading the schedule while
doing advisory work would have redone them. The architect relabelled those two on
2026-12-08; they now read `SHIPPED in 0.110.0, 2026-11-27` and are yours only to
archive.

**Four remain for you:** `:186` and `:252` "after the next cut"; `:265` "queued
for 0.108.0"; `:294` "THE NEXT CUT — DISPATCHED 2026-11-11" for RFC 185 §5.3
screen 1, closed at 0.106.0. Line numbers shifted by the architect's row
insertions at the old `:311`; find them by text, not by line.

**4.4 Thirty-three further live rows** say "after `<a version that has shipped>`"
— 35,713 B that all mean "eligible", which sorts nothing.

**4.5 The archive precedents.** Fourteen files in `docs/changelog-archive/`, an
index table in its `README.md`, and `ROADMAP-shipped-0.31-to-0.52.md` for the
ROADMAP side — note its back-pointer header, which the new file should match.

**4.6 The reconciliation check already reads the archive.** drift-scan reports
`167 tag(s) against 165 CHANGELOG entr(y|ies)` while CHANGELOG.md holds nine, so
it globs `docs/changelog-archive/`. The split must not change that count.

## 5. Report-and-stop gates

- **If the reconciliation figure changes** (other than by 0.111.0's own entry and
  tag), stop. An entry has been lost or duplicated.
- **If any drift-scan pattern's match count changes** — see §8's warning about
  archiving silencing checks — stop and report which pattern and why.
- **If a live row cannot be condensed to 400 B without losing information that
  exists nowhere else**, stop and report that row. Do not delete the information
  and do not quietly exceed the ceiling.
- **If the file does not reach the budget** after §6.2–6.4, stop and report the
  measured figure. Do not raise the budget.

## 6. Change scope

**6.1 CHANGELOG split.** Move the 0.102.0–0.106.0 entries, verbatim and in order,
to `docs/changelog-archive/CHANGELOG-0.102-to-0.106.md`. Follow the existing
archive files' header shape exactly. Add the index row to
`docs/changelog-archive/README.md`. Leave a pointer in CHANGELOG.md if the other
splits did; match whatever they do rather than inventing a new convention.

**6.2 ROADMAP history → archive.** Move the 69 history blocks and the lines
313–2448 prose log to `docs/changelog-archive/ROADMAP-shipped-0.53-to-0.110.md`,
verbatim, with a back-pointer header matching
`ROADMAP-shipped-0.31-to-0.52.md`'s. Index it in the same README.

Verbatim means verbatim. This is a move, not a rewrite; the condensing in §6.3
applies only to rows that **stay**.

**6.3 Condense the 67 live blocks to ≤400 B each.** Each becomes: what the item
is, what state it is in, and the path to the authority that holds the detail. The
detail is not being destroyed — it is in CHANGELOG.md, in `rfcs/`, and in
`.git-exclude/reviewed/`. A row's job is to let a reader find it, not to restate
it.

**6.4 Fix the four remaining false rows (§4.3).** `:294` describes shipped work:
move it to the archive as shipped, with the release named. `:186`, `:252` and
`:265` need a real status — if you cannot tell what it is, that is a §5 report,
not a guess. The two advisory rows are already relabelled; archive them with the
rest of the shipped history.

**6.5 Re-label the 33 "after `<shipped version>`" rows (§4.4)** to a status that
distinguishes them. They are eligible; say so in one word, consistently.

**6.6 Two gates** — §9.

## 7. Explicit non-change scope

- **No edits to the moved text.** Not typo fixes, not reformatting, not date
  normalisation. A verbatim move is auditable; a tidied one is not.
- **No change to RFC 028's budget figures.**
- **No new ROADMAP rows** for 0.111.0's own slices — the architect writes those.
- **No deletion of any archive file**, and nothing moved out of
  `docs/changelog-archive/`.
- **No code changes.** No crate is touched by this slice.
- Do not touch the advisory/backend work — that is the other handoff.

## 8. Task detail worth stating explicitly

**Archiving is not neutral with respect to the gates.** `scripts/drift-scan.sh`
runs a pattern registry in which **six patterns already exclude
`docs/changelog-archive/`** (see the comments at `:62-111`), because an archived
record legitimately describes what was true when written. Consequence: **moving
text into the archive can make a pattern stop examining it**, turning a real
check into a vacuous pass. Three of those patterns name phrases that may well
appear in the ROADMAP history you are about to move.

So: capture `scripts/drift-scan.sh` output **before** any move and **after** the
whole slice, and diff them. Every figure that changes must be explained. A
pattern that went from "1 match, excluded" to "0 matches" is the failure mode to
look for.

**On the 400 B ceiling.** Count bytes, not characters — §4.2's note on why. The
rows contain em-dashes, arrows and Japanese text.

**On the prose release log.** Lines 313–2448 are not table rows, which is why
every previous measurement of this file missed them. They begin
`- ✅ **v0.81.1 — … Shipped 2026-09-03 …**` and run to a `### Later` subsection
around line 2308. Check whether `### Later` holds anything **live** before moving
it — if it does, it stays.

## 9. Assert machine-checkable things mechanically

**9.1 Flip the ROADMAP size report into a gate.** `scripts/drift-scan.sh:918-924`
currently reports and passes. Make it fail above the budget, and drop the
`(not gated, D2)` wording once it does. Do not flip it until §6.2–6.4 land and
the measured file fits — a gate that fails on the commit that introduces it is
worse than no gate.

**9.2 Per-row ceiling.** Assert that every ROADMAP table row is ≤400 B,
reporting the count checked and naming any row that exceeds it with its line
number. Count bytes. Exclude the header and separator rows, and state the
exclusion in the message rather than leaving it implicit.

Follow the script's `ℹ️` convention and print populations, as the existing checks
do (`scanned N … want M`).

## 10. Required tests and evidence

No crate changes, so the host suite is unaffected — **run it anyway** (canonical
command, five `-p` flags, `--features cesauth-frontend/csr`, 12 `test result:`
lines, summed programmatically) to witness that. Then:

Evidence into `.git-exclude/release/0.111.0/`:

1. `scripts/drift-scan.sh` **before** the slice;
2. `scripts/drift-scan.sh` **after**, with both new checks firing;
3. the diff of those two, with every changed figure explained (§8);
4. `wc -c CHANGELOG.md ROADMAP.md` before and after, with the percentages;
5. the per-row check's output, showing 0 rows over 400 B;
6. the reconciliation line, showing the entry and tag counts unchanged except by
   0.111.0 itself;
7. `scripts/route-contracts-check.sh` — 197 routes, unchanged.

## 11. What must NOT be claimed

- Not "the ROADMAP is now under budget" unless the measured figure says so. Give
  the number and the percentage, both measured after the final edit.
- Not "no information was lost". Say where each kind of moved content now lives.
- Not "the schedule is now accurate". You will have fixed four known-false rows,
  and two more were corrected before dispatch; say both numbers, and say that the
  remaining rows were re-labelled, not re-verified.
- Not "drift-scan is unchanged" — it gained two checks. State both.
- Do not call the per-row gate "enforced for future rows" unless it actually runs
  in CI; if it only runs in `drift-scan.sh`, say that.

## 12. Prohibited shortcuts

- **No `rm -rf`** anywhere in the repo.
- Do not condense by truncation. A row cut mid-sentence at 400 B is worse than
  the long row; it reads as corruption.
- Do not move a live row to the archive to get under the ceiling.
- Do not add the gate with a ceiling above 400 B to make it pass.
- Do not regenerate CHANGELOG.md or ROADMAP.md from a script. These are
  hand-written records; move and edit in place.
- Do not skip the before/after drift-scan comparison because "nothing in code
  changed". §8 is precisely about a failure that no code change can cause.

## 13. Acceptance criteria

1. CHANGELOG.md ≈ 41,879 B (~51%), five entries archived verbatim, README indexed.
2. ROADMAP.md at or under 40,960 B, measured in bytes; both histories archived
   verbatim with back-pointer headers; README indexed.
3. All 67 live rows ≤400 B; the detail reachable by the path each row names.
4. The four remaining false rows corrected; the 33 "after `<shipped>`" rows
   consistently re-labelled.
5. Both new drift-scan checks present, firing, and reporting populations.
6. Before/after drift-scan diff produced and every changed figure explained.
7. Reconciliation counts unchanged; 197 routes unchanged; host suite green.

## 14. Known risks

- **The condensing is the slow part** — 64 rows needing judgement, not a script.
  If it must be split, do §6.1, §6.2 and §6.4 first: they are the forced and the
  false-information halves. §6.3 and §6.5 can land as a second commit in the same
  cut.
- **A silenced drift pattern** is the quiet failure here. §8 and §10.3 exist for
  it; do not treat them as optional.
- **`### Later` may hold live items** inside the prose log. Check before moving.
- **Re-labelling 33 rows can lose nuance** — "after 0.97.0" sometimes encodes a
  real dependency rather than just a date. Where it does, keep the dependency in
  the row's text and re-label only the status cell.

## 15. Review request

Report to the architect via a single entry-point path under
`.git-exclude/review-request/`. Lead with: the two measured file sizes and their
percentages; the drift-scan before/after diff with explanations; the count of
rows condensed and any row that hit §5; and what you found in `### Later`. State
the four false rows' new statuses explicitly.

If §6.3/§6.5 were deferred to a second commit, say so plainly in the first line.
