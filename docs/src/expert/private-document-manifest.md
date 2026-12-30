# Private document manifest

**Every document outside git's control that this project relies on, classified.**

`.git-exclude/` is deliberately untracked — it holds the architect/dev-team
workflow, specs, roles and correspondence. That is a legitimate choice, and it
creates a specific hazard: **a private document can quietly become an authority
that no reader of this repository can reach.** It has happened — the Category
A–D taxonomy was a header field on 64 RFCs with its definition only in a private
strategy, and `Tier` `P0`–`P3` was defined nowhere at all.

This manifest is the answer, and it is **gated**: `scripts/drift-scan.sh` fails
when a file appears under the normative directories with no row here, when a row
names a file that is gone, or when a row's named in-repo document does not
exist. A new private document therefore cannot become an authority silently —
it has to be classified first.

**The rule this serves** is in
[contributing.md §Documentation self-containment](./contributing.md): normative
content that tracked files depend on must live in a tracked file; a citation to
a private document is provenance and is permitted only alongside the substance
being cited.

## Classifications

| | meaning |
|---|---|
| **`provenance`** | The repo cites it only as *where a rule came from*. Every citation carries the rule itself inline, so nothing is lost if the document is never seen. |
| **`extracted`** | Its governing content is carried by a named in-repo document. The private copy is the origin; the tracked one is the authority. |
| **`partial`** | Some governing content is in-repo at the named document, and **coverage has not been fully verified**. An honest in-between, not a resting place — each `partial` row is work remaining. |

## Manifest

Paths are relative to `.git-exclude/`. The gate parses this table.

| path | class | in-repo authority | notes |
|---|---|---|---|
| `specs/security-critical-assurance-strategy-v.0.80.2.md` | `extracted` | `docs/src/expert/adr/020-security-assurance-posture.md` | Category A–D, the adopt/pilot/defer/reject direction, §9 design guidance, and the two §5 invariants RFCs 118 and 120 cite as authority. The gap that prompted this manifest. |
| `specs/cesauth-external-design-v2-v0.78.13.md` | `partial` | `docs/src/expert/requirements.md` | The rules that differ from the code are in Requirements since 2026-12-30; screen layouts and wording are not. Describes `0.78.13` and has not been updated since. RFC 132 quotes §4 verbatim before replacing it; the successor is `docs/src/expert/view-rendering-policy.md`. `pages/sessions.rs` cites §S-11 and enumerates its three UX requirements inline. |
| `specs/cesauth-requirements-v2-v0.78.13.md` | `extracted` | `docs/src/expert/requirements.md` | Restated in short on 2026-12-30, each rule with its state. Until then this row was `provenance`, and requirements that the code did not meet were visible to nobody. |
| `specs/mockup` | `provenance` | — | The UI mockup repository. RFC 180 imported from it at pinned revision `df3d9d0`; `scope_breadcrumb.rs` cites external design §8.2 and states the rule inline. |
| `specs/cesauth-handoff-files-260630-0.81.0.tar.gz` | `provenance` | — | A point-in-time archive of handoff files. Historical; nothing tracked depends on its contents. |
| `rules/000-rfc-lifecycle-policy.md` | `extracted` | `rfcs/done/000-rfc-lifecycle-policy.md` | **The tracked copy is the superset** — 700 lines against 617, carrying §22's evidence-term amendment (RFC 151) and a project adoption note the private copy lacks. The authority is already in the repo; this is the ancestor. |
| `rules/project-instructions-general-common.md` | `partial` | `docs/src/expert/contributing.md` | **Verified 2026-11-14, gaps enumerated.** In-repo: RFC management (RFC 000), plans in `rfcs/`/`ROADMAP.md`, changes in `CHANGELOG.md`, mdbook under `docs/src`, Apache-2.0 + author, README shape, and now the English-only rule. **Not in-repo**: the design-before-implementation workflow chain; *"less is more"* as a stated UI/UX principle; the documentation personas; and **the per-release security audit with its threat-model trigger** — see `ROADMAP.md`, which carries all four as rows. |
| `rules/project-instructions-rust.md` | `extracted` | `docs/src/expert/contributing.md` | **Verified and closed 2026-11-14.** All of it is now in-repo at §Test file organization: the `some_mod/tests.rs` separation, the no-`#[test]`-in-impl rule, the split-when-large rule, the `tests/` consistency rule, and the Rust 2024 / 2018+ module layout. It had been enforced by practice for **four releases** (v0.75.0–v0.78.0, test-file modularization) and written nowhere. The rules for heavy local runs, added later, are in §Using the local machine (2026-12-29). |
| `rules/project-instructions-gui-common.md` | `provenance` | — | How UI tests and screenshots are taken. Working instructions; nothing tracked cites it. Its one product requirement, several languages, is in `docs/src/expert/i18n.md` and ADR-013. |
| `rules/project-instructions-local-workflow.md` | `extracted` | `docs/src/expert/contributing.md` | One shared branch, and when a separate one is worth it: §How a change reaches `main`. Scratch builds: §Using the local machine. |
| `roles/high-capability-model-operating-instructions.md` | `partial` | `docs/src/expert/contributing.md` | **Verified 2026-11-14.** In-repo: the authorization boundary (*"Authorization is the boundary between the two documents"*), the architect/dev-team gate split (*"the architect re-runs the release-critical ones"*), and **the major-version authority, written into `ROADMAP.md` §Versioning policy by this audit** — it had been honoured by every release and stated nowhere. The remainder is agent-behavioural instruction, not project documentation, and is deliberately **not** mirrored. |
| `roles/mid-capability-model-operating-instructions.md` | `partial` | `rfcs/handoffs/TEMPLATE.md` | **Verified 2026-11-14.** The implementing role's project-facing obligations are carried by the handoff template — evidence policy, report-and-stop gates, the required test set, prohibited shortcuts, the review-request contents. The rest is agent-behavioural and deliberately not mirrored. |
| `roles/ai-multi-agent-software-development-organization-and-workflow.md` | `partial` | `docs/src/expert/contributing.md` | **Verified 2026-11-14, one gap remains.** Its governance model is in-repo: §2.6's evidence discipline is `rfcs/done/000-rfc-lifecycle-policy.md` **§22** (the tracked copy is the superset that carries it), §2.5's major-version authority is now `ROADMAP.md` §Versioning policy, and the tier split and authorization boundary are in `contributing.md`. §2.3 **design-first development is now in-repo too** — `contributing.md` §Design-first development, with the eight stages mapped to the artifact that carries each, which is also the clearest statement of what the private specifications were for. **This row is now complete; it stays `partial` only because the remaining content is agent-behavioural rather than project documentation.** |

## What this manifest is not

It does **not** publish or summarise the private documents, and it is not a
table of contents for them. It records **what the repository depends on and
where that dependency is satisfied** — nothing more. A `provenance` row is a
statement that the repo needs nothing from that file.

It also does not cover `review-request/`, `reviewed/`, `release/`, `tasks/` or
`upstream/`. Those are **evidence**, not authority: their conclusions are
summarised in the `ROADMAP.md` row, the `CHANGELOG.md` entry or the RFC's own
outcome section, and that summary is what makes a pointer to them acceptable.
The 2026-11-14 audit measured 154 such citations and spot-checked the summaries.
