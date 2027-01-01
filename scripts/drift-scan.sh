#!/usr/bin/env bash
# scripts/drift-scan.sh — detect stale narrative phrases in codebase.
#
# RFC 012 (v0.52.1): Runs on every PR and as part of the release checklist.
# Each pattern corresponds to a claim that was true in an old version of
# cesauth but is now false. A match means a comment or doc still refers to
# a removed subsystem or superseded behavior.
#
# To add a new pattern:
#   1. Identify the stale phrase (be specific — avoid common words).
#   2. Append to PATTERNS with a comment explaining why it's stale.
#   3. Fix any existing hits before merging.
#
# Usage:
#   ./scripts/drift-scan.sh           # exit 0 = clean, exit 1 = stale phrases found
#   ./scripts/drift-scan.sh --verbose # print every matched line (not just files)
#
# RFC 182: with `pipefail` (below), piping a large variable into a reader
# that can exit before reading all of it -- `grep -q`/`grep -*q`, `head`,
# or an `awk` script with its own `exit` -- risks SIGPIPE on the writer.
# Under load, the writer can be scheduled late enough to still be writing
# when the reader is done, and pipefail then reports the pipeline as
# failed (128+13=141) even though the reader's own match succeeded: a
# real match silently reported as a miss. Fixed throughout this file by
# feeding such readers a here-string (`<<<`) instead of a pipe, which has
# no writer process to kill, or by appending `|| true` to a bare
# assignment whose pipe ends in `head`. New checks in this file should
# follow the same rule rather than reintroduce a `cmd | grep -q`/`| head`
# pipe.
set -euo pipefail

VERBOSE=0
[[ "${1:-}" == "--verbose" ]] && VERBOSE=1

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCAN_PATHS=("${REPO_ROOT}/crates" "${REPO_ROOT}/docs" "${REPO_ROOT}/README.md" "${REPO_ROOT}/ROADMAP.md" "${REPO_ROOT}/.github/workflows" "${REPO_ROOT}/package.json" \
    "${REPO_ROOT}/.github/CONTRIBUTING.md" "${REPO_ROOT}/.github/SECURITY.md" \
    "${REPO_ROOT}/TERMS_OF_USE.md" "${REPO_ROOT}/DEPENDENCIES.md" \
    "${REPO_ROOT}/BUNDLE_SIZE_BUDGET.md" "${REPO_ROOT}/verification" \
    "${REPO_ROOT}/rfcs/README.md" "${REPO_ROOT}/wrangler.toml")

# ---------------------------------------------------------------------------
# Coverage (RFC 129 D5).
#
# SCAN_PATHS covers: crates/, docs/, README.md, ROADMAP.md, and — since RFC 138
# D3 — .github/workflows/ and the root package.json, so rules about how CI
# installs tools can see the files that install them.
#
# Deliberately never scanned: lockfiles. They are large, generated, full of
# version strings, and not authored text (RFC 138 §8.5). The root package.json
# is named as a single file rather than reached by recursion, and
# `--exclude="package-lock.json"` keeps any lockfile out of the directory walks.
#
# Reached only locally: generated, gitignored build output under a scanned
# directory — today crates/backend/build/package.json, written by
# `wrangler build`, and absent in CI. No current pattern matches it (RFC 138
# M2). A future pattern that did would pass in CI and fail locally.
#
# Everything else is out by omission: rfcs/, CHANGELOG.md, migrations/, the rest
# of .github/, Makefile, wrangler.toml, scripts/. Nobody has audited these for
# stale phrases or decided whether they belong in SCAN_PATHS — recorded here
# so the next blind spot found in one of them is a known gap, not a surprise.
# A future change that adds one of these to SCAN_PATHS should move it out of
# this list and into the line above.
#
# RFC 028 archive expansion, 2026-10-31: six patterns gained
# `docs/changelog-archive/` in their exclude_regex when the CHANGELOG archive
# grew from v0.49 to v0.84. The root CHANGELOG.md is out of SCAN_PATHS by
# omission (see below), so archiving moves historical text from a file this
# script never reads into a directory it does — and the six entries that fired
# were all *records of removing* the very phrase they matched. The archive is
# immutable history by RFC 028's own policy, so a present-tense claim check over
# it could only ever be satisfied by editing history. That is the same
# reasoning already carried by the patterns at the RFC 114 rename block, now
# applied to six more. **It is a coverage reduction and it is stated here**:
# those six no longer examine the archive, and this registry prints no
# per-pattern coverage figure — a gap recorded for RFC 164's cycle, which is
# already adding checks to this script.
#
# Within docs/, individual PATTERNS entries additionally exclude specific
# historical-record subpaths (ADRs, the changelog archive) via their
# exclude_regex field — see the PATTERNS comment block below. That is a
# per-rule exclusion, distinct from the SCAN_PATHS-level omissions above.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Stale-phrase registry.
# Each entry is "pattern<TAB>reason" or, since RFC 126,
# "pattern<TAB>reason<TAB>exclude_regex" — no literal tabs in the pattern,
# reason, or exclude_regex fields themselves.
# Patterns must be specific enough not to fire on *historical explanations* of
# why something changed (e.g. migration docs legitimately reference "R2 audit").
# Target: present-tense claims about removed behavior.
#
# `exclude_regex` (optional, third field, RFC 126 D3) excludes matches whose
# file path matches the given bash regex. Use it when a pattern is correct
# in a live doc but would also match inside a document that is a deliberate
# historical record — an RFC in `rfcs/done/` or `rfcs/archive/`, an ADR under
# `docs/src/expert/adr/`, or an archived changelog under
# `docs/changelog-archive/`. Those documents describe what was true when they
# were written; rewriting them to match current reality would falsify the
# record (the same principle that keeps `rfcs/done/` and `rfcs/archive/`
# immutable). A pattern with no third field applies everywhere in
# SCAN_PATHS, as before — two-field entries remain fully supported.
# ---------------------------------------------------------------------------
declare -a PATTERNS=(
    # README/intro claim: "all land in R2" — false since v0.32.0.
    "all land in R2	present-tense audit-to-R2 claim (v0.32.0 moved to D1, ADR-010)	docs/changelog-archive/"
    # Binding name removed in v0.32.0.
    "R2_AUDIT	R2_AUDIT binding removed in v0.32.0	docs/changelog-archive/"
    # OTP field naming: v0.50.3 renamed code_plaintext → delivery_payload (RFC 008).
    # Note: the audit/tests.rs denylist file itself references "code_plaintext" as a
    # string to detect — that's intentional and excluded below via grep's -l vs -n.
    # Pattern is specific enough: `code_plaintext:` (field declaration) not a string literal.
    "pub code_plaintext	renamed to delivery_payload in v0.50.3 (RFC 008); field should not re-appear	docs/changelog-archive/"
    # README claim corrected in v0.52.1 (RFC 012).
    #
    # RFC 129 C1-129: excluded on ROADMAP.md. RFC 129 D4 added ROADMAP.md to
    # SCAN_PATHS; this pattern then matched ROADMAP.md:781, which quotes the
    # README's old "No management GUI" claim inside a past-tense description
    # of the RFC 012 fix that corrected it. Rephrasing a quotation of what a
    # doc used to say would falsify the record of what it said — the same
    # reasoning that excludes docs/changelog-archive/ above, applied here
    # because ROADMAP.md's per-release entries are the same kind of
    # historical record, verified by reading all matches in context.
    # Cost: ROADMAP.md's forward-looking planning sections are unprotected
    # from this pattern too — a file-level regex can't isolate the
    # historical entries from the planning ones. Every *other* pattern in
    # this file still scans ROADMAP.md in full; only these five are
    # exempted (see the crates/worker block below for the other four).
    "No management GUI	README claim corrected in v0.52.1 (RFC 012)	ROADMAP\.md|docs/changelog-archive/"
    # RFC 039: OTP must never appear in audit reason (fixed in v0.50.3 / v0.54.1).
    "dev-delivery handle=	OTP dev-delivery format must not appear in non-runbook docs (RFC 030/039)	docs/changelog-archive/"
    # RFC 039: nodejs_compat removed in RFC 038 — catch if it re-appears in wrangler.toml
    # (docs/investigations that reference it by name are exempt)
    # Handled by checking wrangler.toml directly rather than pattern scan
    # RFC 039: Box<dyn MagicLinkMailer> replaced by enum dispatcher (RFC 031).
    # Catch new production usage; historical docs/comments that explain the change are exempt.
    # Use specific pattern: -> Box<dyn MagicLinkMailer> (return type, not in comments)
    "-> Box<dyn MagicLinkMailer>	Box<dyn MagicLinkMailer> return type; use CloudflareMagicLinkMailer enum (RFC 031)"
    # RFC 071: hardcoded version-plus-caption strings in UI footers.
    # Pattern: "vX.Y.Z (some phase descriptor)" — the parenthesised text is the giveaway.
    # CHANGELOG, ROADMAP, and docs may reference bare version numbers without parens;
    # those are historical records and are intentionally excluded by this narrow pattern.
    "v0\.[0-9]\+\.[0-9]\+ (	Hardcoded version-with-caption in source (RFC 071) — remove the version string from footers"
    # RFC 126 D4 / RFC 129 D3: RFC 114 renamed crates/worker -> crates/backend
    # and crates/ui -> crates/frontend. Excluded:
    #   - docs/src/expert/adr/     — historical decision records.
    #   - docs/changelog-archive/  — historical release notes.
    #   - docs/src/expert/tenancy.md — its "## What ships in v0.4.x"
    #     section (roughly lines 351-1099) is a per-subsystem changelog
    #     embedded in a docs/ page, structurally identical to
    #     docs/changelog-archive/: each "### Added in 0.X.0" entry
    #     legitimately names the crate as it was called at that
    #     release. The live content in this file (outside that section)
    #     was manually verified and corrected as of RFC 126; a whole-file
    #     exclusion was used only because this scanner has no way to
    #     exclude a byte range within one file. A future stale reference
    #     introduced in this file's *live* sections will not be caught
    #     by this rule.
    # RFC 129 D3 dropped the former `crates/` exclusion: RFC 129 D1/D2
    # fixed the 19 dead pointers and rephrased the 6 historical
    # statements found under crates/, so the gate now covers it.
    #
    # RFC 129 C1-129: added ROADMAP.md to all four rules below. Same
    # reasoning as the "No management GUI" rule above — ROADMAP.md:154
    # names these exact four patterns while describing RFC 126's fix
    # ("crates/worker / cesauth-ui references... fixed"); rephrasing it
    # would make the entry stop describing what RFC 126 actually did.
    # ROADMAP.md:1262 quotes a TODO that lived at
    # crates/worker/src/flash.rs:215 during the v0.31.0 era — a
    # quotation, not a live claim. Read all eleven matches in context
    # before this exclusion was added (RFC 129 review). Cost and scope:
    # same note as above — ROADMAP.md's planning sections lose coverage
    # from these four patterns only; every other pattern still scans it.
    "crates/worker	RFC 114 renamed crates/worker -> crates/backend	docs/src/expert/adr/|docs/changelog-archive/|docs/src/expert/tenancy\.md|ROADMAP\.md"
    "crates/ui	RFC 114 renamed crates/ui -> crates/frontend	docs/src/expert/adr/|docs/changelog-archive/|docs/src/expert/tenancy\.md|ROADMAP\.md"
    "cesauth-worker	RFC 114 renamed cesauth-worker -> cesauth-backend	docs/src/expert/adr/|docs/changelog-archive/|docs/src/expert/tenancy\.md|ROADMAP\.md"
    "cesauth-ui	RFC 114 renamed cesauth-ui -> cesauth-frontend; the name is wrong in this tree whether it means the crate RFC 114 renamed or the mockup's own crate of the same name — neither belongs here	docs/src/expert/adr/|docs/changelog-archive/|docs/src/expert/tenancy\.md|ROADMAP\.md"
    # RFC 128: audit events moved from R2 objects to D1 rows in v0.32.0
    # (ADR-010), but observability.md described the pre-move architecture
    # until this RFC. Both patterns are specific to the storage-model
    # claim itself, not to "R2" generally — they must not fire on the
    # legitimate `ASSETS` R2 binding references that remain in the same
    # file. Excluded, same as the RFC 126 D3 rules above: ADRs and
    # docs/changelog-archive/ describe the pre-v0.32.0 architecture in
    # the past tense, correctly.
    "Each audit event is one R2 object	audit events have been D1 rows with a hash chain since v0.32.0/ADR-010 (RFC 128)	docs/src/expert/adr/|docs/changelog-archive/"
    "R2 doesn't have SQL	audit-trail query-patterns claim obsoleted by the v0.32.0/ADR-010 move to D1 (RFC 128)	docs/src/expert/adr/|docs/changelog-archive/"
    # RFC 130 M2 pinned the toolchain via rust-toolchain.toml; versioned apt
    # binary names bypass the pin. contributing.md said 1.91 for two releases
    # after CI moved to 1.98.1 (found closing RFC 136). The two excluded files
    # are dated investigation records quoting the commands as they were run.
    # Two rules, not one alternation. Patterns are extended regexes (`grep -E`
    # below), so `\|` is a LITERAL pipe — a first draft written as
    # `cargo-1\.91\|rustc-1\.91` matched only that exact string, i.e. nothing,
    # and the fires/does-not-fire pair caught it before it landed. The dots
    # are escaped for the same reason: `.` is any character under -E.
    "cargo-1\.91	RFC 130 pinned the toolchain in rust-toolchain.toml; use plain cargo, not a versioned apt binary	docs/src/expert/rfc-110-baseline\.md|docs/src/expert/nodejs-compat-investigation\.md|docs/changelog-archive/"
    "rustc-1\.91	RFC 130 pinned the toolchain in rust-toolchain.toml; use plain cargo, not a versioned apt binary	docs/src/expert/rfc-110-baseline\.md|docs/src/expert/nodejs-compat-investigation\.md|docs/changelog-archive/"
    # RFC 138 D3: pins made self-enforcing, by reading the files that install
    # the tools. These are pin guards rather than stale-narrative rules: a hit
    # means an install site no longer names the version DEPENDENCIES.md records.
    #
    # Trunk (RFC 131 C1-R5): `cargo install trunk` without `--version`, with or
    # without `--locked`. `--locked` honours Trunk's own lockfile and still
    # installs its latest release. Anchored at end of line, so it misses both
    # pinned orderings (`--version ... --locked`, `--locked --version ...`) and
    # prose quoting the old command mid-sentence (RFC 138 §11.5, verified).
    "install trunk( --locked)?\s*$	Trunk install without --version; pin it (RFC 131 C1-R5, DEPENDENCIES.md)	docs/changelog-archive/"
    # wrangler (RFC 138 D2): the root package.json must pin wrangler exactly. A
    # range (^, ~, >) lets `npm install` move it and the lockfile moves with it.
    # `npx wrangler` itself is rejected in workflows by the next rule (RFC 138
    # C1-138). The literal quotes are escaped for this bash array. The
    # exclusion scopes it to the root package.json alone -- never a lockfile,
    # never generated output such as crates/backend/build/package.json.
    "\"wrangler\": *\"[\\^~>]	root package.json must pin wrangler exactly, not a range (RFC 138 D2, DEPENDENCIES.md)	crates/|docs/|\.github/|README\.md|ROADMAP\.md"
    # npx wrangler (RFC 138 C1-138): `npx` does not fail when the root install is
    # missing -- it silently runs the npx cache's copy, or in CI fetches the
    # latest release -- so the lockfile protects nothing a job forgets to install.
    # Workflows call node_modules/.bin/wrangler, which fails loudly instead.
    # Scoped by exclusion to .github/workflows: the other scan paths carry prose
    # that names the phrase in order to warn against it.
    # Known limits, recorded: a `#` earlier on the line hides a call, as in
    # `run: echo "#" && npx wrangler`, because comment lines must not match. The
    # Makefile and scripts/ are outside SCAN_PATHS, so this rule does not guard
    # them, and nothing else does automatically.
    "^[^#]*npx wrangler	npx wrangler bypasses the pin when the root install is missing; call node_modules/.bin/wrangler (RFC 138 C1-138)	crates/|docs/|README\.md|ROADMAP\.md|package\.json|DEPENDENCIES\.md"
    # RFC 170: credentialed-flows.yml took the release set from thirteen
    # workflows to fourteen. `grep -n "thirteen" scripts/drift-scan.sh`
    # returned nothing before this entry — the count was unguarded prose,
    # this project's signature failure mode, so the next workflow added to
    # the release set would leave contributing.md's "thirteen"/"fourteen"
    # wording stale exactly the way this one just did. No exclude_regex:
    # rfcs/ is out of SCAN_PATHS by omission (see the header comment above),
    # so RFCs 166/168/172's own "thirteen gates" — correct historical
    # statements about the tree on their own dispatch date — are never
    # scanned by this script in the first place, and
    # docs/changelog-archive/'s "twelve ... instead of thirteen" line does
    # not match this pattern's exact wording either way.
    "thirteen (workflows|names|checks)	RFC 170 moved the release workflow set from thirteen to fourteen; contributing.md's three prose counts must track .github/release-gate-manifest.json's release array, not restate a superseded figure"
    # 2026-12-29 documentation audit: names that the pages used and that do not
    # exist. `crates/` is excluded: some code comments still have them, and a
    # comment is changed together with its code. secrets.md names the two mail
    # keys on purpose, to say that nothing reads them.
    "cesauth-prod([^u]|$)	the D1 database is called cesauth	crates/|docs/src/expert/adr/|docs/changelog-archive/"
    "cesauth-db	the D1 database is called cesauth	crates/|docs/src/expert/adr/|docs/changelog-archive/"
    "MAGIC_LINK_MAIL_API_KEY|MAILER_API_KEY	no code reads this; see docs/src/deployment/email-delivery.md	crates/|docs/src/expert/adr/|docs/changelog-archive/|deployment/secrets\.md"
    "SESSION_INDEX_AUDIT_BATCH_LIMIT	no code reads this	crates/|docs/src/expert/adr/|docs/changelog-archive/"
    "cdn-cgi/handler/scheduled	use wrangler dev --test-scheduled and /__scheduled	crates/|docs/src/expert/adr/|docs/changelog-archive/"
    "contributing\.md.? *(#|§) *(Cutting|Publishing|Choosing)	releasing has its own page: docs/src/expert/releasing.md	crates/|docs/src/expert/adr/|docs/changelog-archive/"
)

found=0

for entry in "${PATTERNS[@]}"; do
    IFS=$'\t' read -r pattern reason exclude_regex <<< "$entry"

    matches=()
    for path in "${SCAN_PATHS[@]}"; do
        if [[ -e "$path" ]]; then
            while IFS= read -r line; do
                # Match exclude_regex against the file path only (the part
                # before the first `:line_number:` separator) — not the
                # whole line, which also contains the matched *content* and
                # would otherwise spuriously self-exclude (e.g. a pattern
                # for "crates/worker" would match "crates/" inside its own
                # matched text on every hit, everywhere).
                if [[ -n "$exclude_regex" ]]; then
                    hit_path="${line%%:*}"
                    # RFC 129 C1-129: fail loudly if the extraction did not
                    # produce something path-shaped. `grep` omits the filename
                    # prefix for a single bare-file argument (standard
                    # behaviour, GNU and otherwise) — without `-H` above, this
                    # silently yielded the *line number*, so every exclusion on
                    # a bare-file SCAN_PATHS entry matched nothing and looked
                    # configured while doing nothing. `-H` prevents that case;
                    # this guard catches the class, so the next variant is
                    # loud instead of inert.
                    if [[ "$hit_path" != */* ]] && [[ "$hit_path" != *.rs && "$hit_path" != *.md && "$hit_path" != *.toml && "$hit_path" != *.yml && "$hit_path" != *.json ]]; then
                        echo "drift-scan: BROKEN — exclude_regex cannot be applied." >&2
                        echo "  pattern:        $pattern" >&2
                        echo "  extracted path: '$hit_path' (not path-shaped)" >&2
                        echo "  from line:      $line" >&2
                        echo "  grep is not emitting a filename prefix; the exclusion would be inert." >&2
                        exit 2
                    fi
                    if [[ "$hit_path" =~ $exclude_regex ]]; then
                        continue
                    fi
                fi
                matches+=("$line")
            done < <(grep -rHn --include="*.rs" --include="*.md" --include="*.toml" --include="*.yml" --include="*.json" --exclude="package-lock.json" \
                         -E "$pattern" "$path" 2>/dev/null || true)
        fi
    done

    if [[ ${#matches[@]} -gt 0 ]]; then
        echo "STALE: \"$pattern\" ($reason)"
        if [[ $VERBOSE -eq 1 ]]; then
            for m in "${matches[@]}"; do
                echo "  $m"
            done
        fi
        found=$((found + 1))
    fi
done

if [[ $found -gt 0 ]]; then
    echo ""
    echo "$found stale-phrase pattern(s) detected."
    echo "Update or remove the stale text, then re-run this script."
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 108: hardcoded URL paths in production UI templates.
#
# Catalog at `crates/core/src/routes.rs` is the single source of truth. UI
# templates must reference `cesauth_core::routes::*` constants and builders
# rather than embed URL string literals. The catalog mirrors what the worker
# actually registers; drift between catalog and worker is caught at the
# worker side (route registration referencing the catalog).
#
# **Exemptions** (intentional — do NOT migrate these):
#   - Any standalone `tests.rs` file: tests assert on rendered URLs by
#     string. If a catalog entry drifts, these tests should fail loudly
#     — that's their job.
#   - Any line at or below a `#[cfg(test)]` or `mod tests` marker in a
#     production .rs file: same reasoning. We assume the convention that
#     `mod tests` is the last item in the file, which holds across the
#     codebase.
#   - `tenant_admin/oidc_clients.rs`: pre-existing orphan UI (RFC 017),
#     worker route not registered. See file's module docstring.
#   - `tenancy_console/forms/membership_add.rs`: pre-existing orphan UI,
#     form action URLs not registered by the worker. See file's module
#     docstring.
# ---------------------------------------------------------------------------

ui_url_matches=()
while IFS= read -r -d '' file; do
    case "$file" in
        */tests.rs)                                continue ;;
        # v0.75.0: test files split out under tests/ subdirs (per the
        # dev guidelines' 500-ELOC threshold). Same exemption rationale
        # as standalone tests.rs files — these are rendering test
        # fixtures, deliberately keeping hardcoded URLs as drift
        # detectors.
        */tests/*.rs)                              continue ;;
        */tenant_admin/oidc_clients.rs)            continue ;;
        */tenancy_console/forms/membership_add.rs) continue ;;
    esac
    while IFS= read -r hit; do
        [[ -n "$hit" ]] && ui_url_matches+=("$hit")
    done < <(awk -v fname="$file" '
        /^#\[cfg\(test\)\]/ { exit }
        /^mod tests/         { exit }
        { print fname ":" NR ":" $0 }
    ' "$file" | grep -E '"/(admin|me|oidc|auth|login|logout|magic-link|\.well-known)/' \
              | grep -v '// RFC 108 exempt' \
              | grep -v 'path!("/' \
              | grep -v 'path="/' \
              || true)
done < <(find "${REPO_ROOT}/crates/frontend/src" -name '*.rs' \
    -not -path '*/pages/*' \
    -not -path '*/components/*' \
    -not -name 'app.rs' \
    -print0)
# NOTE: crates/frontend/src/pages/**, crates/frontend/src/components/**,
# and app.rs are intentionally excluded from the RFC 108 check.  These are
# Leptos CSR component files; their URL strings are fetch() calls, form
# actions, <A href=...>/<Route path=...> declarations. RFC 108 was written
# for SSR template functions where cesauth_core::routes::* was the clear
# alternative. A follow-up RFC will decide whether to share route constants
# between backend and frontend crates, at which point these files can be
# brought back into scope.
#
# `components/` joined this exclusion at RFC 180 (R2b): it existed before
# only as `components/primitives/`, none of which link anywhere, so this
# gap was latent until R2b's shells/nav files (the first components/ code
# with real href literals) tripped it. Same code, same reasoning as
# pages/ and app.rs above — not a new exemption, a late discovery of an
# existing one's true boundary.

if [[ ${#ui_url_matches[@]} -gt 0 ]]; then
    echo "RFC 108: hardcoded URL paths in production UI templates"
    echo "  (use cesauth_core::routes::* instead; see crates/core/src/routes.rs)"
    if [[ $VERBOSE -eq 1 ]]; then
        for m in "${ui_url_matches[@]}"; do
            echo "  $m"
        done
    else
        echo "  ${#ui_url_matches[@]} hits — re-run with --verbose to list"
    fi
    echo ""
    echo "RFC 108 violations detected (see above)."
    echo "Migrate to cesauth_core::routes::* or add to the exemption list"
    echo "in scripts/drift-scan.sh with a rationale comment."
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 169: the book must contain its own pages.
#
# `docs/src/SUMMARY.md` is mdbook's table of contents — a page not reached
# from it by a `(./<relpath>)` entry is never built, never linked from the
# book's own nav, and never shows up for a reader who did not already know
# the exact URL. RFC 169 found eleven such pages, two of them pages a reader
# would reasonably expect to find (route-contracts.md, contributing.md), and
# one live consequence: a page already IN the book linked to one that was
# not, a dead link on the published site.
#
# Two checks, not one, because they are different claims:
#   1. Coverage    -- every docs/src/**/*.md is reachable from SUMMARY.md,
#                      or is a named, dated, reasoned exclusion.
#   2. Link integrity -- no page the book builds links to a .md the book
#                      does not build (which coverage alone cannot catch:
#                      a page can be in-book and still link to one that
#                      is not).
#
# Same discipline as E4's NAMED_NON_HANDLERS and E6's two exemption lists:
# a declared-out entry carries a reason, and one matching no file this run
# is stale -- a pre-authorised exclusion for whatever lands at that path
# next, reviewed by nobody.
# ---------------------------------------------------------------------------

DOCS_SRC="${REPO_ROOT}/docs/src"
SUMMARY_MD="${DOCS_SRC}/SUMMARY.md"

declare -a DOCS_DECLARED_OUT=(
    "expert/rfc-110-baseline.md	a dated audit of the v0.71.0 codebase, taken for RFC 110 -- a record of a moment, not a page a reader navigates to"
    "expert/nodejs-compat-investigation.md	RFC 025 Step 2's investigation record -- same reason as rfc-110-baseline.md"
)

# `(./<relpath>.md)` entries in SUMMARY.md, relpath relative to docs/src/ --
# every entry in this file uses the `./` form (confirmed: 78 of 78 `.md`
# links in SUMMARY.md match this exact shape; a bare-filename or `../` entry
# would need mdbook's own nesting rules anyway, which SUMMARY.md does not use).
docs_inbook_set=$(grep -oE '\]\(\./[^)]+\.md\)' "$SUMMARY_MD" | sed -E 's/^\]\(\.\///; s/\)$//' | sort -u)

docs_scanned=0
docs_inbook_count=0
docs_declared_count=0
docs_unreachable_count=0
docs_unreachable_report=""
docs_declared_matched=""

while IFS= read -r -d '' file; do
    rel="${file#${DOCS_SRC}/}"
    docs_scanned=$((docs_scanned + 1))
    if grep -Fxq "$rel" <<< "$docs_inbook_set"; then
        docs_inbook_count=$((docs_inbook_count + 1))
        continue
    fi
    declared=0
    for entry in "${DOCS_DECLARED_OUT[@]}"; do
        decl_path="${entry%%$'\t'*}"
        if [[ "$rel" == "$decl_path" ]]; then
            docs_declared_count=$((docs_declared_count + 1))
            docs_declared_matched="${docs_declared_matched}${decl_path}\n"
            declared=1
            break
        fi
    done
    [[ $declared -eq 1 ]] && continue
    docs_unreachable_count=$((docs_unreachable_count + 1))
    docs_unreachable_report="${docs_unreachable_report}${rel}\n"
done < <(find "$DOCS_SRC" -name "*.md" ! -name "SUMMARY.md" -print0)

if [[ "$docs_scanned" -ne "$((docs_inbook_count + docs_declared_count + docs_unreachable_count))" ]]; then
    echo "drift-scan: BROKEN -- docs coverage arithmetic does not close:" >&2
    echo "  ${docs_scanned} scanned != ${docs_inbook_count} in-book +" >&2
    echo "  ${docs_declared_count} declared + ${docs_unreachable_count} unreachable." >&2
    exit 2
fi

if [[ "$docs_scanned" -eq 0 ]]; then
    echo "drift-scan: BROKEN -- found ZERO .md files under docs/src; the docs" >&2
    echo "  coverage check would pass vacuously. The scan path is wrong." >&2
    exit 2
fi

echo "ℹ️   docs coverage: scanned ${docs_scanned} page(s) under docs/src -- ${docs_inbook_count} in-book, ${docs_declared_count} declared out, ${docs_unreachable_count} unreachable"

docs_coverage_failed=0

if [[ -n "$docs_unreachable_report" ]]; then
    echo ""
    echo "docs page(s) not reachable from SUMMARY.md and not declared out:"
    printf '%b' "$docs_unreachable_report" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  Add a SUMMARY.md entry, or add it to DOCS_DECLARED_OUT in"
    echo "  scripts/drift-scan.sh with a reason."
    docs_coverage_failed=1
fi

docs_declared_stale=""
for entry in "${DOCS_DECLARED_OUT[@]}"; do
    decl_path="${entry%%$'\t'*}"
    if ! grep -Fxq "$decl_path" <<< "$(printf '%b' "$docs_declared_matched")"; then
        docs_declared_stale="${docs_declared_stale}${decl_path}\n"
    fi
done

if [[ -n "$docs_declared_stale" ]]; then
    echo ""
    echo "DOCS_DECLARED_OUT entr(y|ies) matching NO scanned file this run (stale):"
    printf '%b' "$docs_declared_stale" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  The file behind this entry was added to SUMMARY.md, renamed, or"
    echo "  removed -- remove it from DOCS_DECLARED_OUT above, rather than"
    echo "  leaving a pre-authorised exclusion nobody is reviewing."
    docs_coverage_failed=1
fi

if [[ "$docs_coverage_failed" -eq 1 ]]; then
    exit 1
fi

# Link integrity: every `.md` link inside an IN-BOOK page must resolve to
# another in-book page, if it resolves under docs/src/ at all. Links that
# resolve OUTSIDE docs/src/ (an RFC under ../../../rfcs/, say) are out of
# scope -- a different, much larger check this one does not attempt.
#
# Each file's newlines are flattened to spaces BEFORE extraction: at least
# one real link wraps its target across two source lines
# (`adr/012-session-hardening.md`'s own
# `[ADR-011: ...](\n  011-....md)`), and grep matches a pattern spanning an
# embedded newline as ONE match either way -- flattening first means `-o`
# still emits exactly one match per link, each on its own output line, so
# the `while read` loop below sees one target per iteration rather than
# that one link's target arriving split across two.
docs_link_scanned=0
docs_link_seen=0
docs_link_absolute=0
docs_link_outside=0
docs_link_unresolvable=0
docs_link_broken=""

while IFS= read -r -d '' file; do
    rel="${file#${DOCS_SRC}/}"
    grep -Fxq "$rel" <<< "$docs_inbook_set" || continue
    dir=$(dirname "$file")
    while IFS= read -r target; do
        [[ -z "$target" ]] && continue
        docs_link_seen=$((docs_link_seen + 1))
        target="${target%%#*}"
        # Trim leading/trailing whitespace left over from a target that
        # wrapped across source lines before the tr/grep flattening above.
        target="${target#"${target%%[![:space:]]*}"}"
        target="${target%"${target##*[![:space:]]}"}"
        # Every `continue` below is a link this check does NOT validate, so
        # each one is counted by name. `docs_link_scanned` counts only what
        # was actually checked: a denominator that includes what a check
        # skipped is the same overstatement E6's census was built to stop
        # (RFC 152 half C cycle 2), and this check is its first caller.
        if [[ "$target" == http://* || "$target" == https://* ]]; then
            docs_link_absolute=$((docs_link_absolute + 1))
            continue
        fi
        resolved=$(realpath -m --relative-to="$DOCS_SRC" "${dir}/${target}" 2>/dev/null) || {
            docs_link_unresolvable=$((docs_link_unresolvable + 1)); continue; }
        case "$resolved" in
            ..*) docs_link_outside=$((docs_link_outside + 1)); continue ;;  # outside docs/src -- out of scope
        esac
        docs_link_scanned=$((docs_link_scanned + 1))
        if ! grep -Fxq "$resolved" <<< "$docs_inbook_set"; then
            docs_link_broken="${docs_link_broken}${rel} -> ${resolved}\n"
        fi
    done < <(tr '\n' ' ' < "$file" | grep -oE '\]\([^)]+\.md(#[^)]*)?\)' | sed -E 's/^\]\(//; s/\)$//')
done < <(find "$DOCS_SRC" -name "*.md" ! -name "SUMMARY.md" -print0)

if [[ "$docs_link_scanned" -eq 0 ]]; then
    echo "drift-scan: BROKEN -- found ZERO .md links across in-book pages; the" >&2
    echo "  link-integrity check would pass vacuously." >&2
    exit 2
fi

docs_link_broken_count=$(printf '%b' "$docs_link_broken" | grep -c . || true)
if [[ $((docs_link_scanned + docs_link_absolute + docs_link_outside + docs_link_unresolvable)) -ne "$docs_link_seen" ]]; then
    echo "drift-scan: BROKEN -- link-integrity census does not close:" \
         "${docs_link_seen} seen != ${docs_link_scanned} checked +" \
         "${docs_link_absolute} absolute + ${docs_link_outside} outside docs/src +" \
         "${docs_link_unresolvable} unresolvable. This is a bug in the check." >&2
    exit 2
fi

echo "ℹ️   docs link integrity: saw ${docs_link_seen} .md link(s) in in-book pages --" \
     "${docs_link_scanned} checked, ${docs_link_absolute} absolute/http," \
     "${docs_link_outside} resolving outside docs/src (out of scope)," \
     "${docs_link_unresolvable} unresolvable; ${docs_link_broken_count} broken"

if [[ -n "$docs_link_broken" ]]; then
    echo ""
    echo "in-book page(s) linking to a .md the book does not build:"
    printf '%b' "$docs_link_broken" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  Add the target to SUMMARY.md, or fix the link."
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 164 — the rfcs/ link sweep.
#
# Every relative-path `.md` link inside rfcs/**/*.md must resolve to a file
# that exists. Unlike the docs/src link check above, this one is NOT bounded
# to rfcs/ itself: a cross-reference may legitimately point into docs/src/
# (an ADR) or docs/changelog-archive/ (a release record), and both are in
# scope. Only a true absolute URL (http/https) is out of scope; everything
# else is a path this check resolves relative to the linking file's own
# directory and tests for existence on disk.
#
# Same discipline as DOCS_DECLARED_OUT above: a declared-out entry carries a
# reason, and one matching no broken link this run is stale.
# ---------------------------------------------------------------------------

RFCS_DIR="${REPO_ROOT}/rfcs"

# One entry. `rfcs/handoffs/.../implementation-handoff.md` quotes RFC 164 §4's
# own example-link shape — the same one de-linked in done/000 and
# archive/019 by this cycle — while describing that fix. The handoff was
# added one commit after cc5329b's own 20-link census, so it was never part
# of that count, and it is prose the dispatching architect wrote about this
# very rule, not a navigational cross-reference anyone follows.
declare -a RFCS_LINK_DECLARED_OUT=(
    # Empty by design, and the staleness check below keeps it honest when it
    # is. The one entry this list held on arrival exempted the dispatching
    # handoff's own quotation of RFC 164 §4's example-link shape; that quote
    # was de-linked instead, which is the same transformation RFC 164 §4
    # chose for the fourteen examples in done/000 and archive/019. An
    # exemption list of one, existing only because a document quotes link
    # syntax, is worse than the de-linking the RFC already settled on.
    #
    # Known limitation, recorded rather than built: the extractor does not
    # skip inline-code spans, so `[text](path.md)` inside backticks is still
    # read as a link. Stripping code spans is the principled fix and is a
    # check of its own; until someone needs it, de-linking is one line and
    # an exemption is a standing one.
)

rfcs_link_seen=0
rfcs_link_absolute=0
rfcs_link_unresolvable=0
rfcs_link_scanned=0
rfcs_link_declared_count=0
rfcs_link_broken=""
rfcs_link_declared_matched=""

while IFS= read -r -d '' file; do
    rel="${file#${REPO_ROOT}/}"
    dir=$(dirname "$file")
    while IFS= read -r target; do
        [[ -z "$target" ]] && continue
        rfcs_link_seen=$((rfcs_link_seen + 1))
        target="${target%%#*}"
        target="${target#"${target%%[![:space:]]*}"}"
        target="${target%"${target##*[![:space:]]}"}"
        if [[ "$target" == http://* || "$target" == https://* ]]; then
            rfcs_link_absolute=$((rfcs_link_absolute + 1))
            continue
        fi
        resolved=$(realpath -m "${dir}/${target}" 2>/dev/null) || {
            rfcs_link_unresolvable=$((rfcs_link_unresolvable + 1)); continue; }
        rfcs_link_scanned=$((rfcs_link_scanned + 1))
        if [[ ! -f "$resolved" ]]; then
            key="${rel} -> ${target}"
            declared=0
            for entry in "${RFCS_LINK_DECLARED_OUT[@]}"; do
                decl_key="${entry%%$'\t'*}"
                if [[ "$key" == "$decl_key" ]]; then
                    rfcs_link_declared_count=$((rfcs_link_declared_count + 1))
                    rfcs_link_declared_matched="${rfcs_link_declared_matched}${decl_key}\n"
                    declared=1
                    break
                fi
            done
            [[ $declared -eq 1 ]] && continue
            resolved_rel="${resolved#${REPO_ROOT}/}"
            rfcs_link_broken="${rfcs_link_broken}${rel} -> ${target} (resolves to ${resolved_rel})\n"
        fi
    done < <(tr '\n' ' ' < "$file" | grep -oE '\]\([^)]+\.md(#[^)]*)?\)' | sed -E 's/^\]\(//; s/\)$//')
done < <(find "$RFCS_DIR" -name "*.md" -print0)

if [[ "$rfcs_link_scanned" -eq 0 ]]; then
    echo "drift-scan: BROKEN -- found ZERO relative .md links across rfcs/; the" >&2
    echo "  rfcs/ link check would pass vacuously." >&2
    exit 2
fi

rfcs_link_broken_count=$(printf '%b' "$rfcs_link_broken" | grep -c . || true)
if [[ $((rfcs_link_scanned + rfcs_link_absolute + rfcs_link_unresolvable)) -ne "$rfcs_link_seen" ]]; then
    echo "drift-scan: BROKEN -- rfcs/ link census does not close:" \
         "${rfcs_link_seen} seen != ${rfcs_link_scanned} checked +" \
         "${rfcs_link_absolute} absolute + ${rfcs_link_unresolvable} unresolvable." \
         "This is a bug in the check." >&2
    exit 2
fi

echo "ℹ️   rfcs/ link sweep: saw ${rfcs_link_seen} .md link(s) across rfcs/**/*.md --" \
     "${rfcs_link_scanned} checked, ${rfcs_link_absolute} absolute/http," \
     "${rfcs_link_unresolvable} unresolvable; ${rfcs_link_broken_count} broken," \
     "${rfcs_link_declared_count} declared out"

rfcs_link_failed=0

if [[ -n "$rfcs_link_broken" ]]; then
    echo ""
    echo "rfcs/ link(s) not resolving to a file that exists:"
    printf '%b' "$rfcs_link_broken" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  Fix the link, or add it to RFCS_LINK_DECLARED_OUT in"
    echo "  scripts/drift-scan.sh with a reason."
    rfcs_link_failed=1
fi

rfcs_link_declared_stale=""
for entry in "${RFCS_LINK_DECLARED_OUT[@]}"; do
    decl_key="${entry%%$'\t'*}"
    if ! grep -Fxq "$decl_key" <<< "$(printf '%b' "$rfcs_link_declared_matched")"; then
        rfcs_link_declared_stale="${rfcs_link_declared_stale}${decl_key}\n"
    fi
done

if [[ -n "$rfcs_link_declared_stale" ]]; then
    echo ""
    echo "RFCS_LINK_DECLARED_OUT entr(y|ies) matching NO broken link this run (stale):"
    printf '%b' "$rfcs_link_declared_stale" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  The link behind this entry was fixed or removed -- remove it from"
    echo "  RFCS_LINK_DECLARED_OUT above, rather than leaving a pre-authorised"
    echo "  exclusion nobody is reviewing."
    rfcs_link_failed=1
fi

if [[ "$rfcs_link_failed" -eq 1 ]]; then
    exit 1
fi

# Every RFC has a row in rfcs/README.md. Fourteen were missing on 2026-12-29,
# and nothing noticed, because a missing row is not a broken link.
rfc_index_checked=0
rfc_index_missing=""
for f in "$RFCS_DIR"/{proposed,accepted,done,archive}/*.md; do
    [[ -f "$f" ]] || continue
    rfc_index_checked=$((rfc_index_checked + 1))
    rfc_rel="./${f#"${RFCS_DIR}/"}"
    grep -Fq "](${rfc_rel})" "$RFCS_DIR/README.md" || rfc_index_missing="${rfc_index_missing}    ${rfc_rel}\n"
done
if [[ "$rfc_index_checked" -eq 0 ]]; then
    echo "drift-scan: BROKEN -- found no RFC files; the index check scanned nothing." >&2
    exit 2
fi
echo "ℹ️   rfcs/ index: ${rfc_index_checked} RFC file(s), $(printf '%b' "$rfc_index_missing" | grep -c . || true) without a row in rfcs/README.md"
if [[ -n "$rfc_index_missing" ]]; then
    echo "❌  Add these to rfcs/README.md:" >&2
    printf '%b' "$rfc_index_missing" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 168 §3.1 — tag <-> CHANGELOG reconciliation, both directions.
#
# Every `X.Y.Z` git tag needs a `## [X.Y.Z]` CHANGELOG entry (root
# CHANGELOG.md or an archive file under docs/changelog-archive/) and vice
# versa. The two directions are named separately, as releasing.md's own
# rule does: "tagged, never documented" and "documented, never tagged" have
# different remedies.
#
# REQUIRES a full git history with tags -- `git tag` returns nothing useful
# against a shallow, tag-less checkout. See the implementation report for
# what this needs from CI; this script does not attempt to detect or work
# around a shallow clone.
#
# The ten historical mismatches are a named, dated exemption, carrying
# releasing.md's own "do not add to this list" as the reason for the
# five already recorded there, plus the five earliest tags researched for
# this cycle. Staleness-checked (RFC 165 §3's pattern), so it cannot quietly
# grow.
# ---------------------------------------------------------------------------

declare -a RELEASE_RECORD_EXEMPT=(
    "tagged-never-documented	0.1.0	predates CHANGELOG record-keeping -- the earliest entry in docs/changelog-archive/CHANGELOG-0.1-to-0.30.md is 0.2.1, and nothing before it was ever documented"
    "tagged-never-documented	0.2.0	predates CHANGELOG record-keeping -- same reason as 0.1.0"
    "tagged-never-documented	0.3.1	tagged ~7 minutes after 0.3.0 on 2026-04-25 with no entry of its own; the archive's own Versioning history note's re-alignment table does not address it either"
    "tagged-never-documented	0.4.0	re-aligned by the archive's Versioning history note: this tarball's content is documented under CHANGELOG heading 0.5.0, not under its own tag"
    "tagged-never-documented	0.50.2	tagged, but its content is narrated inside the surrounding 0.50.1 and 0.50.3 entries' prose (docs/changelog-archive/CHANGELOG-0.50-to-0.59.md) rather than given its own heading"
    "tagged-never-documented	0.79.6	releasing.md's pre-existing ruling: five patch releases (0.79.1-0.79.6) added seventeen registered routes during RFC 115 Phase C with no corresponding CHANGELOG headings -- do not add to this list"
    "documented-never-tagged	0.50.3	releasing.md's pre-existing list -- do not add to this list"
    "documented-never-tagged	0.64.0	releasing.md's pre-existing list -- do not add to this list"
    "documented-never-tagged	0.78.13	releasing.md's pre-existing list: the declared baseline of the governing requirements and external-design specs, so the tree those documents describe cannot be checked out -- do not add to this list"
    "documented-never-tagged	0.79.7	releasing.md's pre-existing list -- do not add to this list"
)

CHANGELOG_FILES=("${REPO_ROOT}/CHANGELOG.md")
while IFS= read -r -d '' f; do CHANGELOG_FILES+=("$f"); done < <(find "${REPO_ROOT}/docs/changelog-archive" -name "*.md" -print0)

release_tag_list=$(git -C "$REPO_ROOT" tag)
release_entry_list=$(grep -hoE '^## \[[0-9]+\.[0-9]+\.[0-9]+\]' "${CHANGELOG_FILES[@]}" | sed -E 's/^## \[//; s/\]$//' | sort -u)

release_tags_compared=0
release_entries_compared=0
release_a_violations=""   # tagged, never documented
release_b_violations=""   # documented, never tagged
release_a_matched=""
release_b_matched=""

while IFS= read -r tag; do
    [[ -z "$tag" ]] && continue
    release_tags_compared=$((release_tags_compared + 1))
    if ! grep -Fxq "$tag" <<< "$release_entry_list"; then
        exempted=0
        for entry in "${RELEASE_RECORD_EXEMPT[@]}"; do
            IFS=$'\t' read -r dir ver _ <<< "$entry"
            if [[ "$dir" == "tagged-never-documented" && "$ver" == "$tag" ]]; then
                release_a_matched="${release_a_matched}${tag}\n"
                exempted=1
                break
            fi
        done
        [[ $exempted -eq 1 ]] || release_a_violations="${release_a_violations}${tag}\n"
    fi
done <<< "$release_tag_list"

mapfile -t release_workspace_version_lines < <(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' "${REPO_ROOT}/Cargo.toml")
release_workspace_version="${release_workspace_version_lines[0]:-}"
if [[ -z "$release_workspace_version" ]]; then
    echo "drift-scan: BROKEN -- could not read [workspace.package] version from" >&2
    echo "  Cargo.toml; the in-flight-release arm below would silently stop" >&2
    echo "  exempting the release being cut." >&2
    exit 2
fi
release_b_in_flight=""

while IFS= read -r entry_ver; do
    [[ -z "$entry_ver" ]] && continue
    release_entries_compared=$((release_entries_compared + 1))
    if ! grep -Fxq "$entry_ver" <<< "$release_tag_list"; then
        exempted=0
        # The release being cut right now is documented and not yet tagged, by
        # construction: the entry is written in the very commit the tag will
        # point at, so the tag cannot exist when this runs. Without this arm
        # the check fails on every release commit, which would make it
        # impossible to cut a release with a green gate -- found while cutting
        # 0.91.2, the release that added the check.
        #
        # Scoped so it exempts exactly one version and only the right one: the
        # workspace version in Cargo.toml. That makes the arm stricter than a
        # blanket "newest entry" allowance would be -- an entry for any other
        # untagged version still fails, and so does an entry written for a
        # version nobody bumped to.
        if [[ "$entry_ver" == "$release_workspace_version" ]]; then
            release_b_in_flight="$entry_ver"
            exempted=1
        fi
        for entry in "${RELEASE_RECORD_EXEMPT[@]}"; do
            [[ $exempted -eq 1 ]] && break
            IFS=$'\t' read -r dir ver _ <<< "$entry"
            if [[ "$dir" == "documented-never-tagged" && "$ver" == "$entry_ver" ]]; then
                release_b_matched="${release_b_matched}${entry_ver}\n"
                exempted=1
                break
            fi
        done
        [[ $exempted -eq 1 ]] || release_b_violations="${release_b_violations}${entry_ver}\n"
    fi
done <<< "$release_entry_list"

if [[ "$release_tags_compared" -eq 0 || "$release_entries_compared" -eq 0 ]]; then
    echo "drift-scan: BROKEN -- tag/CHANGELOG reconciliation compared ZERO" >&2
    echo "  tags or ZERO entries. git tag likely returned nothing (shallow" >&2
    echo "  clone?) -- this check would otherwise pass vacuously." >&2
    exit 2
fi

release_a_violation_count=$(printf '%b' "$release_a_violations" | grep -c . || true)
release_b_violation_count=$(printf '%b' "$release_b_violations" | grep -c . || true)

echo "ℹ️   release reconciliation: compared ${release_tags_compared} tag(s) against" \
     "${release_entries_compared} CHANGELOG entr(y|ies) -- ${release_a_violation_count}" \
     "tagged-never-documented unexempted, ${release_b_violation_count}" \
     "documented-never-tagged unexempted${release_b_in_flight:+ (plus ${release_b_in_flight}, the release being cut)}"

release_failed=0

if [[ -n "$release_a_violations" ]]; then
    echo ""
    echo "tag(s) with no CHANGELOG entry, and not in RELEASE_RECORD_EXEMPT:"
    printf '%b' "$release_a_violations" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    release_failed=1
fi

if [[ -n "$release_b_violations" ]]; then
    echo ""
    echo "CHANGELOG entr(y|ies) with no matching tag, and not in RELEASE_RECORD_EXEMPT:"
    printf '%b' "$release_b_violations" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    release_failed=1
fi

release_exempt_stale=""
for entry in "${RELEASE_RECORD_EXEMPT[@]}"; do
    IFS=$'\t' read -r dir ver _ <<< "$entry"
    if [[ "$dir" == "tagged-never-documented" ]]; then
        grep -Fxq "$ver" <<< "$(printf '%b' "$release_a_matched")" || release_exempt_stale="${release_exempt_stale}${dir}: ${ver}\n"
    else
        grep -Fxq "$ver" <<< "$(printf '%b' "$release_b_matched")" || release_exempt_stale="${release_exempt_stale}${dir}: ${ver}\n"
    fi
done

if [[ -n "$release_exempt_stale" ]]; then
    echo ""
    echo "RELEASE_RECORD_EXEMPT entr(y|ies) matching NO mismatch this run (stale):"
    printf '%b' "$release_exempt_stale" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  The tag or entry behind this one was fixed -- remove it from" \
         "RELEASE_RECORD_EXEMPT above, rather than leaving a pre-authorised" \
         "exclusion nobody is reviewing."
    release_failed=1
fi

if [[ "$release_failed" -eq 1 ]]; then
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 028 slice B, T5 -- the CHANGELOG byte budget, enforced rather than
# merely stated.
#
# RFC 028 Step 5 specified this as runnable bash and it was never built;
# the only thing reading the budget before this cut was
# scripts/changelog-archive-split.sh's own guard, which only ran when a
# human ran the script by hand. BUDGET_KB=80 there uses `wc -c / 1024`,
# i.e. KiB, so this check uses the same 80 * 1024 = 81920 definition --
# a gate disagreeing with its own remedy tool by 1,920 B over a KB/KiB
# mismatch would be its own defect.
#
# ROADMAP.md is gated further down, since it was condensed on 2026-12-29.
# ---------------------------------------------------------------------------

CHANGELOG_BUDGET_BYTES=81920
changelog_bytes=$(wc -c < "${REPO_ROOT}/CHANGELOG.md")
changelog_pct=$(( changelog_bytes * 100 / CHANGELOG_BUDGET_BYTES ))
changelog_headroom=$(( CHANGELOG_BUDGET_BYTES - changelog_bytes ))

echo "ℹ️   changelog budget: CHANGELOG.md is ${changelog_bytes} bytes of" \
     "${CHANGELOG_BUDGET_BYTES} (${changelog_pct}% of budget," \
     "${changelog_headroom} bytes headroom)"

roadmap_bytes=$(wc -c < "${REPO_ROOT}/ROADMAP.md")
roadmap_budget_bytes=$((40 * 1024))

echo "ℹ️   roadmap budget: ROADMAP.md is ${roadmap_bytes} bytes of" \
     "${roadmap_budget_bytes} ($((roadmap_bytes * 100 / roadmap_budget_bytes))% of budget)"

# ---------------------------------------------------------------------------
# 0.111.0 handoff slice 3 -- ROADMAP.md per-row byte ceiling (RFC 028's own
# "a row is a summary and a path" rule, made mechanical).
#
# Scans the "Next minor releases" table only -- the header row and the
# `|---|---|---|` separator are excluded by name below, not silently
# skipped. A hard failure since 2026-12-29, when the rows were condensed,
# and so is the total size above. Zero scanned rows also fail: then the
# heading or the header row changed, and nothing was checked.
# ---------------------------------------------------------------------------

ROADMAP_ROW_CEILING_BYTES=400
roadmap_row_table_start=$(grep -n '^### Next minor releases$' "${REPO_ROOT}/ROADMAP.md" | head -1 | cut -d: -f1 || true)
roadmap_row_checked=0
roadmap_row_over=""
if [[ -n "$roadmap_row_table_start" ]]; then
    in_table=0
    rlineno=$((roadmap_row_table_start - 1))
    while IFS= read -r rline; do
        rlineno=$((rlineno + 1))
        if [[ "$rline" == '| Release | Level | Content |' ]]; then
            in_table=1
            continue
        fi
        if [[ "$in_table" -eq 1 && "$rline" == '|---|---|---|' ]]; then
            continue
        fi
        if [[ "$in_table" -eq 1 && "$rline" != '|'* ]]; then
            break
        fi
        if [[ "$in_table" -eq 1 ]]; then
            roadmap_row_checked=$((roadmap_row_checked + 1))
            rbytes=$(printf '%s' "$rline" | wc -c)
            if [[ "$rbytes" -gt "$ROADMAP_ROW_CEILING_BYTES" ]]; then
                roadmap_row_over="${roadmap_row_over}${rlineno} (${rbytes} B)\n"
            fi
        fi
    done < <(tail -n "+${roadmap_row_table_start}" "${REPO_ROOT}/ROADMAP.md")
fi
roadmap_row_over_count=$(printf '%b' "$roadmap_row_over" | grep -c . || true)
roadmap_total_pipe_rows=$(grep -c '^|' "${REPO_ROOT}/ROADMAP.md")
roadmap_shipped_pipe_rows=$((roadmap_total_pipe_rows - roadmap_row_checked - 2))

echo "ℹ️   roadmap per-row ceiling: scanned" \
     "${roadmap_row_checked} table row(s) under ### Next minor releases" \
     "(header/separator excluded) against a ${ROADMAP_ROW_CEILING_BYTES}-byte" \
     "ceiling -- ${roadmap_row_over_count} over; ${roadmap_shipped_pipe_rows}" \
     "more pipe row(s) in other tables are out of scope for this check" \
     "(short one-liners, already the right shape)"
if [[ "$roadmap_row_over_count" -gt 0 ]]; then
    printf '%b' "$roadmap_row_over" | while IFS= read -r l; do [[ -n "$l" ]] && echo "    line $l"; done
    echo "❌  ROADMAP.md rows over ${ROADMAP_ROW_CEILING_BYTES} bytes. Summarise, and link to the RFC." >&2
    exit 1
fi
if [[ "$roadmap_row_checked" -eq 0 ]]; then
    echo "❌  ROADMAP.md: no rows found under '### Next minor releases'; the check scanned nothing." >&2
    exit 1
fi
if [[ "$roadmap_bytes" -gt "$roadmap_budget_bytes" ]]; then
    echo "❌  ROADMAP.md is ${roadmap_bytes} bytes, over its ${roadmap_budget_bytes}-byte budget." \
         "Move finished or historical text to docs/changelog-archive/." >&2
    exit 1
fi

if [[ "$changelog_bytes" -gt "$CHANGELOG_BUDGET_BYTES" ]]; then
    echo ""
    echo "CHANGELOG.md is ${changelog_bytes} bytes, over the" \
         "${CHANGELOG_BUDGET_BYTES}-byte (80 KB) budget by" \
         "$((changelog_bytes - CHANGELOG_BUDGET_BYTES)) bytes."
    echo ""
    echo "  Run scripts/changelog-archive-split.sh <newest-version-to-archive>" \
         "-- it archives everything AT that version and OLDER, same as the" \
         "tool's own usage text -- to move that range into" \
         "docs/changelog-archive/, and record the split in" \
         "docs/changelog-archive/README.md's own dated note (RFC 028)."
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 168 §3.2, amended by RFC 181 (2026-11-07) -- the level backstop, plus
# the route-set diff RFC 168 does not itself specify.
#
# §3.2 as written: "a patch must not, versus the previous tag, add a
# registered route, add a migration, or change rust-version." Under RFC 181
# minor is the default, so a patch is now the exception someone has argued
# for, and this backstop is the mechanical half of validating that
# argument -- the argument's own prose is for review, not this script
# (RFC 168 §6 "Do not").
#
# Corrected from the RFC's own text: it must be add OR REMOVE. 0.92.3 was
# cut as a patch and REMOVED two live URLs -- RFC 168's Enforcement note's
# own finding, and the reason RFC 181 exists. An addition-only test would
# not have caught the thing it exists to catch.
#
# Computed and reported on EVERY run, at every level, including an
# ordinary non-release commit -- a check exercised only by the rare patch
# claim rots silently between claims, this project's single most repeated
# defect (RFC 168 §3's own finding, point 3). Only a CONTRADICTED patch
# claim fails the build; everything else prints and falls through.
#
# RFC 182's lesson applied from the start: every reader below is either a
# file read via `$(<file)`/a file argument, or fed a pipe from a real
# command into a non-`-q`, non-`-m`, non-`head` reader (reads to EOF, no
# early exit, no SIGPIPE risk) -- never `cmd | grep -q`/`| head`/
# `| awk '...exit'`.
# ---------------------------------------------------------------------------

LEVEL_LIB_RS="${REPO_ROOT}/crates/backend/src/lib.rs"
LEVEL_CARGO_TOML="${REPO_ROOT}/Cargo.toml"

# Echoes every "METHOD path" pair registered in lib.rs, sorted and
# de-duplicated, one per line. $1: a git ref to read it from ("" for the
# working tree). Keyed on method+path, not path alone (§4.1): a path
# surviving one method's removal while losing another is invisible if
# path alone is the key.
level_route_pairs() {
    local ref="$1" content
    if [[ -z "$ref" ]]; then
        content=$(<"$LEVEL_LIB_RS")
    else
        content=$(git -C "$REPO_ROOT" show "${ref}:crates/backend/src/lib.rs" 2>/dev/null) || return 1
    fi
    grep -oE '\.(get|post|put|delete|patch)_async *\( *"[^"]+"' <<< "$content" \
        | sed -E 's/\.([a-z]+)_async *\( *"(.*)"/\1 \2/' | LC_ALL=C sort -u
}

level_tag_list_clean=$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' <<< "$release_tag_list" | LC_ALL=C sort -V)
level_latest_tag=$(tail -1 <<< "$level_tag_list_clean")

if [[ -z "$level_latest_tag" ]]; then
    echo "drift-scan: BROKEN -- no clean X.Y.Z tag found; the level backstop" >&2
    echo "  needs a previous tag to compare the working tree against." >&2
    exit 2
fi

level_current_version="$release_workspace_version"

IFS='.' read -r level_cur_maj level_cur_min level_cur_pat <<< "$level_current_version"
IFS='.' read -r level_tag_maj level_tag_min level_tag_pat <<< "$level_latest_tag"

if (( level_cur_maj != level_tag_maj )); then
    level_category="unexpected"
elif (( level_cur_min > level_tag_min )); then
    level_category="minor"
elif (( level_cur_min < level_tag_min )); then
    level_category="unexpected"
elif (( level_cur_pat > level_tag_pat )); then
    level_category="patch_claim"
elif (( level_cur_pat < level_tag_pat )); then
    level_category="unexpected"
else
    level_category="no_release"
fi

level_current_routes=$(level_route_pairs "")
if ! level_tag_routes=$(level_route_pairs "$level_latest_tag"); then
    echo "drift-scan: BROKEN -- could not read crates/backend/src/lib.rs at tag" >&2
    echo "  ${level_latest_tag} via git show." >&2
    exit 2
fi

# RFC 179 §10.1's lesson, applied here before it bites rather than after:
# `level_route_pairs` sorts with `LC_ALL=C`; `comm` validates its two inputs'
# order against the shell's OWN active locale unless told otherwise, and
# the two disagree for at least one real pair of tags in this repo's own
# history (found verifying this exact line against 0.92.2 -> 0.92.3, which
# does not sort identically under `LC_ALL=C` and this machine's default
# locale) -- `comm` then refuses with "not in sorted order" rather than
# silently misordering. `LC_ALL=C` is required, not cosmetic.
level_routes_added=$(LC_ALL=C comm -23 <(printf '%s\n' "$level_current_routes") <(printf '%s\n' "$level_tag_routes"))
level_routes_removed=$(LC_ALL=C comm -13 <(printf '%s\n' "$level_current_routes") <(printf '%s\n' "$level_tag_routes"))
level_routes_added_count=$(grep -c . <<< "$level_routes_added" || true)
level_routes_removed_count=$(grep -c . <<< "$level_routes_removed" || true)
level_route_pair_count=$(grep -c . <<< "$level_current_routes" || true)

echo "ℹ️   route surface vs ${level_latest_tag}: ${level_route_pair_count} pairs --" \
     "${level_routes_added_count} added, ${level_routes_removed_count} removed"

case "$level_category" in
    minor)
        echo "ℹ️   level backstop: ${level_current_version} is a minor over" \
             "${level_latest_tag} -- nothing to validate"
        ;;
    no_release)
        echo "ℹ️   level backstop: ${level_current_version} equals the latest tag" \
             "(${level_latest_tag}) -- not a release commit"
        ;;
    unexpected)
        echo "❌  level backstop: ${level_current_version} versus latest tag" \
             "${level_latest_tag} is not a shape this project has (a major bump," \
             "or a version below the latest tag) -- not guessing, reporting" >&2
        exit 1
        ;;
    patch_claim)
        echo "ℹ️   level backstop: ${level_current_version} is a PATCH claim over" \
             "${level_latest_tag} -- validating routes, migrations, rust-version"

        level_migrations_now=$(git -C "$REPO_ROOT" ls-tree -r --name-only HEAD -- migrations | grep -c . || true)
        level_migrations_tag=$(git -C "$REPO_ROOT" ls-tree -r --name-only "$level_latest_tag" -- migrations | grep -c . || true)

        level_rust_version_now=$(grep -oE 'rust-version[[:space:]]*=[[:space:]]*"[^"]+"' "$LEVEL_CARGO_TOML")
        level_rust_version_tag=$(git -C "$REPO_ROOT" show "${level_latest_tag}:Cargo.toml" 2>/dev/null \
            | grep -oE 'rust-version[[:space:]]*=[[:space:]]*"[^"]+"')

        level_violations=""
        if [[ "$level_routes_added_count" -ne 0 || "$level_routes_removed_count" -ne 0 ]]; then
            level_violations="${level_violations}route set changed (${level_routes_added_count} added, ${level_routes_removed_count} removed) versus ${level_latest_tag} -- a patch must not add OR remove a registered route\n"
        fi
        if [[ "$level_migrations_now" -ne "$level_migrations_tag" ]]; then
            level_violations="${level_violations}migration count changed (${level_migrations_tag} -> ${level_migrations_now}) versus ${level_latest_tag} -- a patch must not add a migration\n"
        fi
        if [[ "$level_rust_version_now" != "$level_rust_version_tag" ]]; then
            level_violations="${level_violations}rust-version changed (${level_rust_version_tag} -> ${level_rust_version_now}) versus ${level_latest_tag} -- an MSRV bump is a minor (RFC 168 §4.1)\n"
        fi

        if [[ -n "$level_violations" ]]; then
            echo "❌  PATCH claim ${level_current_version} contradicted versus ${level_latest_tag}:" >&2
            printf '%b' "$level_violations" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line" >&2; done
            echo "" >&2
            echo "    Re-level to minor (RFC 181's default), or show why the change does" >&2
            echo "    not actually add caller obligation." >&2
            exit 1
        fi
        ;;
esac

# ---------------------------------------------------------------------------
# RFC 176 §6.1 — colour contrast gate.
#
# e2e/specs/accessibility.spec.ts runs axe over two pages (/ and /login),
# so the tokens actually failing contrast -- rendered in admin/operator
# flash banners, badges and callouts -- are invisible to that gate (same
# shape as RFC 166's finding: a gate whose coverage is narrower than the
# claim a reader takes from it). This is pure arithmetic over the token
# table itself instead, so it needs no browser and runs on every push.
#
# Parses design_tokens.rs ITSELF (never a transcription of it -- a gate
# reading its own copy of the thing it checks is a failure mode this
# project keeps finding) and recomputes the WCAG relative-luminance
# contrast ratio for every semantic pair (RFC 176 §2's reasoning: AAA
# 7:1, not AA 4.5:1, because contrast sensitivity declines with age).
#
# Hex parsing is POSIX-safe (an index() lookup over "0123456789abcdef",
# not gawk's strtonum() -- no script in this repo relies on a gawk
# extension today) even though CI's awk is gawk in practice.
#
# RFC 176 §6.1b: a gate reading only design_tokens.rs was green while
# templates/chrome.rs -- consumed by the magic-link-sent page, the TOTP
# enroll/verify/recovery-codes pages, and generic error pages, all real
# end-user surfaces -- carried the pre-176 values untouched. Same shape
# as §3's own finding about axe, recurring inside the fix for it. Both
# files are parsed now.
#
# Nineteen pairs are checked: `design_tokens.rs`'s four semantic tokens
# (--success/--warning/--danger/--info) against their own --*-bg
# partner, light and dark (8 pairs); `chrome.rs`'s own copy of the same
# four, same shape, no scope tokens (8 pairs, chrome.rs has none per
# design_tokens.rs's own module doc -- "End-user UI has no scope
# badge"); and `design_tokens.rs`'s three scope badge tokens
# (--scope-system/--scope-tenancy/--scope-tenant) against white, the
# background `admin/frame.rs`'s `.scope-badge` rule actually renders
# them on as foreground text (3 pairs). Three more tokens -- the scope
# badges' own dark-mode override -- are declared out rather than
# silently skipped: see design_tokens.rs's module doc for why "white"
# is not an honest claim about what they render on. `unclassified` must
# be 0, the same discipline E4/E6/E7 use.
# ---------------------------------------------------------------------------

DESIGN_TOKENS_RS="${REPO_ROOT}/crates/frontend/src/design_tokens.rs"
CHROME_RS="${REPO_ROOT}/crates/frontend/src/templates/chrome.rs"
CONTRAST_THRESHOLD=7.0

declare -a CONTRAST_DECLARED_OUT=(
    "scope-system (dark)	admin/frame.rs's .scope-badge background has no dark-mode override of its own, so there is no real background this override renders on that a check against white could honestly claim -- see design_tokens.rs's module doc"
    "scope-tenancy (dark)	same reason as scope-system (dark)"
    "scope-tenant (dark)	same reason as scope-system (dark)"
)

contrast_results=$(awk '
    function hex2dec(h,   i, n, c, v) {
        h = tolower(h)
        n = 0
        for (i = 1; i <= length(h); i++) {
            c = substr(h, i, 1)
            v = index("0123456789abcdef", c) - 1
            n = n * 16 + v
        }
        return n
    }
    function lin(c) {
        c = c / 255.0
        if (c <= 0.03928) return c / 12.92
        return ((c + 0.055) / 1.055) ^ 2.4
    }
    function luminance(hex,   r, g, b) {
        r = hex2dec(substr(hex, 1, 2))
        g = hex2dec(substr(hex, 3, 2))
        b = hex2dec(substr(hex, 5, 2))
        return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
    }
    function contrast(h1, h2,   l1, l2, lighter, darker) {
        l1 = luminance(h1); l2 = luminance(h2)
        lighter = (l1 > l2) ? l1 : l2
        darker  = (l1 > l2) ? l2 : l1
        return (lighter + 0.05) / (darker + 0.05)
    }
    # Matches both `r##"..."##;` (design_tokens.rs, pre-escaped for
    # format!() argument position) and `r#"..."#;` (chrome.rs, consumed
    # as a plain value) -- the two constants use different raw-string
    # hash counts, not different token-line shapes.
    {
        if (match($0, /^pub const ([A-Za-z_]+): &str = r#+"/, m)) {
            constname = m[1]; indark = 0; next
        }
        if (constname == "") next
        if ($0 ~ /"#+;/) { constname = ""; next }
        if ($0 ~ /@media \(prefers-color-scheme: dark\)/) { indark = 1; next }
        if (match($0, /--([a-z0-9-]+):[ \t]*#([0-9a-fA-F]{6});/, m2)) {
            val[constname ":" indark ":" m2[1]] = tolower(m2[2])
        }
    }
    END {
        split("success warning danger info", names, " ")
        split("DESIGN_TOKENS_FMT BASE_CSS", consts, " ")
        split("design_tokens.rs chrome.rs", labels, " ")
        for (c = 1; c <= 2; c++) {
            cn = consts[c]; lbl = labels[c]
            for (i = 1; i <= 4; i++) {
                n = names[i]
                fg = val[cn ":0:" n]; bg = val[cn ":0:" n "-bg"]
                if (fg == "" || bg == "") { print lbl " light-" n "\tUNPARSED\t" fg "\t" bg; continue }
                print lbl " light-" n "\t" contrast(fg, bg) "\t#" fg "\t#" bg
            }
            for (i = 1; i <= 4; i++) {
                n = names[i]
                fg = val[cn ":1:" n]; bg = val[cn ":1:" n "-bg"]
                if (fg == "" || bg == "") { print lbl " dark-" n "\tUNPARSED\t" fg "\t" bg; continue }
                print lbl " dark-" n "\t" contrast(fg, bg) "\t#" fg "\t#" bg
            }
        }
        split("scope-system scope-tenancy scope-tenant", snames, " ")
        for (i = 1; i <= 3; i++) {
            n = snames[i]
            fg = val["SCOPE_TOKENS_FMT:0:" n]
            if (fg == "") { print n " (light) vs white\tUNPARSED\t" fg "\t#ffffff"; continue }
            print n " (light) vs white\t" contrast(fg, "ffffff") "\t#" fg "\t#ffffff"
        }
    }
' "$DESIGN_TOKENS_RS" "$CHROME_RS")

contrast_scanned=22
contrast_checked=0
contrast_declared_count=${#CONTRAST_DECLARED_OUT[@]}
contrast_unclassified=0
contrast_violations=""

while IFS=$'\t' read -r pair ratio fg bg; do
    [[ -z "$pair" ]] && continue
    if [[ "$ratio" == "UNPARSED" ]]; then
        contrast_unclassified=$((contrast_unclassified + 1))
        contrast_violations="${contrast_violations}${pair}: could not parse a hex value for this pair out of design_tokens.rs (fg=${fg:-?} bg=${bg:-?})\n"
        continue
    fi
    contrast_checked=$((contrast_checked + 1))
    if (( $(awk -v r="$ratio" -v t="$CONTRAST_THRESHOLD" 'BEGIN { print (r < t) }') )); then
        contrast_violations="${contrast_violations}${pair}: ${fg} on ${bg} is ${ratio}:1, below ${CONTRAST_THRESHOLD}:1\n"
    fi
done <<< "$contrast_results"

if [[ "$contrast_scanned" -ne "$((contrast_checked + contrast_declared_count + contrast_unclassified))" ]]; then
    echo "drift-scan: BROKEN -- contrast gate arithmetic does not close:" >&2
    echo "  ${contrast_scanned} scanned != ${contrast_checked} checked +" >&2
    echo "  ${contrast_declared_count} declared out + ${contrast_unclassified} unclassified." >&2
    exit 2
fi

violation_count=$(printf '%b' "$contrast_violations" | grep -c . || true)

echo "ℹ️   colour contrast: scanned ${contrast_scanned} token(s) -- ${contrast_checked}" \
     "checked against ${CONTRAST_THRESHOLD}:1 (AAA), ${contrast_declared_count} declared" \
     "out, ${contrast_unclassified} unclassified -- ${violation_count} below threshold"

if [[ -n "$contrast_violations" ]]; then
    echo ""
    echo "colour pair(s) below ${CONTRAST_THRESHOLD}:1:"
    printf '%b' "$contrast_violations" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 183 — Verus narrow pilot: drift check between the proof copy and
# production.
#
# `verification/totp_truncation.rs` is a COPY of `crates/core/src/totp.rs`'s
# dynamic-truncation block, because Verus needs its own `verus!{}`-annotated
# toolchain and cannot verify the real `compute_code` (it goes through
# `hmac`/`sha1`, external crates Verus does not understand). RFC 183 §4's own
# finding: a copy that drifts from production verifies fiction, the same
# class of mistake RFC 171 Q1 already paid for once (a caller matching a
# `PortError` the real adapter could never produce, with a green suite).
#
# Byte-comparison of the five extracted statements -- this does not need to
# understand Rust, only that the two blocks of text are identical. No
# production code change: the five lines in totp.rs are matched by their own
# existing, unmodified content (`let offset = ...` through the `bin_code`
# expression), not by a marker comment added to production. The copy DOES
# carry `BEGIN`/`END` marker comments -- that file is not production code,
# and the markers are what let this check find the block without also
# matching the verus! lemmas or `fn main` around it.
#
# RFC 182's rule applies: every reader below is a file argument or a
# here-string, never a pipe into `grep -q`/`head`/`awk '...exit'`.
# ---------------------------------------------------------------------------

VERUS_COPY="${REPO_ROOT}/verification/totp_truncation.rs"
TOTP_RS="${REPO_ROOT}/crates/core/src/totp.rs"

if [[ -f "$VERUS_COPY" ]]; then
    if [[ ! -f "$TOTP_RS" ]]; then
        echo "drift-scan: BROKEN -- ${VERUS_COPY} exists but ${TOTP_RS} does not;" >&2
        echo "  the RFC 183 pilot's drift check has nothing to compare against." >&2
        exit 2
    fi

    # The copy's own marked region -- exact text, including indentation,
    # between (not including) its BEGIN/END marker-comment lines.
    verus_block=$(awk '
        /RFC 183 drift-check region: BEGIN/ { capturing = 1; next }
        /RFC 183 drift-check region: END/   { capturing = 0 }
        capturing { print }
    ' "$VERUS_COPY")

    # Production's own five lines, found by their own existing content --
    # the `let offset = ...` line this block has always started with,
    # plus the four lines of the `bin_code` expression that follow it.
    # `grep -n` reads the file directly (a file argument, not a pipe); its
    # output is captured whole via `mapfile`, never piped into a reader
    # that could exit early (RFC 182) -- and an array length check catches
    # "zero matches" and "more than one match" as the same kind of error,
    # rather than a `head -1` silently picking the first of an ambiguous set.
    mapfile -t offset_line_matches < <(grep -n '^    let offset = (result\[19\] & 0x0f) as usize;$' "$TOTP_RS")
    if [[ "${#offset_line_matches[@]}" -ne 1 ]]; then
        echo "❌  RFC 183 pilot drift check: expected exactly one line in" >&2
        echo "    ${TOTP_RS} matching the truncation block's anchor, found" >&2
        echo "    ${#offset_line_matches[@]} -- compute_code's offset/bin_code lines moved," >&2
        echo "    were reworded, or were deleted. Re-point this check at wherever" >&2
        echo "    the block now lives, or re-derive it from scratch." >&2
        exit 2
    fi
    offset_line="${offset_line_matches[0]%%:*}"
    totp_block=$(sed -n "${offset_line},$((offset_line + 4))p" "$TOTP_RS")

    if [[ "$verus_block" == "$totp_block" ]]; then
        echo "ℹ️   RFC 183 pilot: verification/totp_truncation.rs's marked region" \
             "matches crates/core/src/totp.rs:${offset_line}-$((offset_line + 4))" \
             "byte-for-byte -- the proof is about the code that actually runs"
    else
        echo "❌  RFC 183 pilot: verification/totp_truncation.rs has DRIFTED from" >&2
        echo "    crates/core/src/totp.rs:${offset_line}-$((offset_line + 4)) -- the Verus" >&2
        echo "    proof is no longer about the code that runs in production." >&2
        echo "" >&2
        echo "    verification/totp_truncation.rs's marked region:" >&2
        printf '%s\n' "$verus_block" | while IFS= read -r line; do echo "      $line" >&2; done
        echo "" >&2
        echo "    crates/core/src/totp.rs:${offset_line}-$((offset_line + 4)):" >&2
        printf '%s\n' "$totp_block" | while IFS= read -r line; do echo "      $line" >&2; done
        echo "" >&2
        echo "    Update verification/totp_truncation.rs's marked region to match" >&2
        echo "    production exactly, then re-run Verus by hand -- a passing proof" >&2
        echo "    about the OLD text is not evidence about the NEW text." >&2
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# RFC 185 §5.2 — a natural-language literal anywhere in
# crates/frontend/src/{pages,components,admin,templates,tenancy_console,
# tenant_admin} fails the build, Japanese AND English (D6) — nine documents
# plus a code comment have cited an admin-console-is-Japanese-only policy as
# settled law for years (RFC 185 §2), and none of them was a gate.
#
# Matcher N (RFC 185 §4 F1), reproduced verbatim from the handoff's own
# probe: for each file, truncate at the first `#[cfg(test)]` line and drop
# comment lines, then count (a) any string literal containing kana/CJK
# (round 1, UNCHANGED since -- see ROUND 2 below for the one place its
# reach was extended without touching its own code), plus (b) a widened
# English/CJK literal count, which round 2 below replaces entirely and
# describes in full. D7: test code is excluded by construction (the
# truncation) AND by path
# (`*/tests/*`, `tests.rs`) — a standalone tests.rs file has no
# `#[cfg(test)]` line of its own to truncate at, since it is included
# conditionally from its parent module.
#
# D4/D8: the baseline is a per-file DESCENDING CEILING, not an exemption
# list — eighteen numbers that may only go down, needing no edit when a
# literal is deleted and failing loudly when one is added. D5: ceiling slack
# is a hard failure (a file's real count dropping below its ceiling fails
# until the ceiling is lowered), same discipline as E6_BEARER_LEGACY_EXEMPT's
# own staleness rule in route-contracts-check.sh:1961-1979 — copied in spirit
# here, not literally: E6's rule is existence-based (did this entry match
# ANY row this run), this one is value-based (does this entry's ceiling
# equal this run's actual count), because unlike an exemption list a ceiling
# has a specific number to be stale AT.
#
# ROUND 2 (RFC 185 §5.2 gate-widening handoff): round 1's clause (b) only
# ever saw a `view!` text child filling its ENTIRE line, so a literal
# sharing a line with its own tags (`<th scope="col">"Seq"</th>`) and
# essentially all of `admin/`, `tenancy_console/`, `tenant_admin/` (which
# hold their text inside `format!` raw-string HTML, never a standalone
# quoted line) were invisible -- the gate's own `0` for those three
# directories was a weaker claim than it read as (F-A, demonstrated by
# screen 1). Clause (b) is now a small lexer, not one regex:
#
#   - NORMAL mode (ordinary Rust code, including a `view!` text child in
#     full) matches a QUOTED text node anywhere on its line, not only
#     filling it. Requiring the quotes is what keeps a Rust generic
#     (`-> Result<`, `Vec<T>`, ...) structurally unmatchable -- generics
#     are never quoted, so there is no exclusion list to maintain for
#     them, by construction rather than by guessing a shape.
#   - HTML mode (inside a `format!`/raw-string HTML fragment, tracked
#     across raw-string hash counts and escaped quotes) matches an
#     UNQUOTED text node, joined across every source line the enclosing
#     string spans (a sentence can sit on its own line between a `</span>`
#     above it and a `</p>` below -- `admin/alerts.rs`). `<script>`,
#     `<style>` and `<pre>` bodies are stripped first (code/preformatted
#     content, not prose; without this, a whole joined stylesheet or a
#     runbook `curl` example reads as "one literal" once joined). `<code>`
#     ALONE is not stripped -- a short inline `<code>RUNBOOK_URL</code>` or
#     `<code>super-bootstrap</code>` is prose-adjacent but not prose
#     itself, and is deliberately counted rather than excluded (see below).
#   - HTML mode also now matches a CJK text node (1+ kana/CJK character,
#     no Latin-letter floor) -- clause (a) only ever sees CJK wrapped in a
#     literal Rust quote, so a raw-string HTML fragment's CJK (the
#     `admin/frame.rs` family's Japanese skip-link, `pages/operator/
#     audit_chain.rs`'s nine hardcoded chain-verification strings) was as
#     invisible as English used to be, on the exact same three frame
#     files AND in `pages/`, not only the server directories.
#
# What this still does NOT see, named rather than silently left wrong
# (the handoff's own "what must not be claimed" bar):
#   - A NORMAL-mode literal that is an all-lowercase, space-separated
#     sentence with no digits or punctuation (`admin/safety.rs`'s
#     "all buckets verified within staleness window") is indistinguishable
#     from a CSS class list (`"card-grid"`) by shape alone, and the
#     CSS-class exclusion stays in NORMAL mode because removing it would
#     reintroduce the matcher's very first false-positive class. This is
#     the same accepted gap round 1 named for the same file; it is a
#     NORMAL-mode-only accident -- the identical exclusion was never
#     ported into HTML mode, because a class attribute's value lives
#     inside a tag's own `<...>`, never between one tag's `>` and the
#     next's `<`, so HTML-mode text nodes were never at risk of this
#     confusion to begin with.
#   - A bare, lowercase, hyphen-or-underscore-shaped identifier rendered
#     inside a sentence (`admin/tokens.rs`'s `super-bootstrap`, `admin_
#     tokens`) is counted as debt, not excluded, by a deliberate decision:
#     unlike an `UPPER_SNAKE` env-var name (excluded -- `RUNBOOK_URL`),
#     there is no shape that reliably separates this from a real two-word
#     label, and a role-badge word matching its own enum variant's name
#     (`"super"`, `"read_only"`) is counted for the same reason -- it is
#     plausible real UI text, not a mechanical artifact.
#   - A text node is assumed not to cross a `<script>`/`<style>`/`<pre>`
#     boundary itself (i.e. these three never nest one inside another in
#     this codebase) and a raw string's hash count is assumed to be
#     literal (`r#"`, `r##"`, ...; no byte-string or char-literal lexing).
#     Neither has a counter-example in this codebase as of this cut.
# ---------------------------------------------------------------------------

I18N_FRONTEND_SRC="${REPO_ROOT}/crates/frontend/src"

# file (relative to crates/frontend/src) <TAB> ceiling. 68 rows, rebaselined
# from this cut's own matcher (round 2, RFC 185 gate-widening handoff D4) --
# this REPLACES round 1's 18-row table wholesale rather than editing it,
# since most numbers changed for a measurement reason, not a tree reason
# (D1: this cut converts nothing). `templates/security_center.rs` and
# `templates/totp.rs` keep an explicit `0` entry per D5 -- confirmed still
# 0 under the new matcher too, their text is 100% `lookup()` interpolation.
declare -a I18N_CEILINGS=(
    "admin/alerts.rs	10"
    "admin/config_edit.rs	27"
    "admin/config.rs	27"
    "admin/cost.rs	12"
    "admin/frame.rs	3"
    "admin/operations.rs	4"
    "admin/overview.rs	23"
    "admin/safety.rs	32"
    "admin/tokens.rs	45"
    "components/domain/role_impact.rs	4"
    "components/primitives/confirm_dialog.rs	4"
    "components/primitives/density_toggle.rs	2"
    "components/primitives/error_summary.rs	1"
    "components/primitives/permission_denied.rs	1"
    "components/shells/operator_shell.rs	7"
    "components/shells/tenant_admin_shell.rs	3"
    "pages/login.rs	8"
    "pages/operator/audit_chain.rs	0"
    "pages/operator/audit.rs	2"
    "pages/operator/clients.rs	2"
    "pages/operator/console.rs	4"
    "pages/operator/tenancy.rs	0"
    "pages/security_center.rs	31"
    "pages/sessions.rs	18"
    "pages/tenant_admin/forms.rs	11"
    "pages/tenant_admin/invitations.rs	16"
    "pages/tenant_admin/organizations.rs	5"
    "pages/tenant_admin/overview.rs	15"
    "pages/tenant_admin/subscription.rs	4"
    "pages/tenant_admin/users.rs	10"
    "pages/totp.rs	17"
    "templates/chrome.rs	1"
    "tenancy_console/forms/group_create.rs	8"
    "tenancy_console/forms/group_delete.rs	7"
    "tenancy_console/forms/membership_add.rs	11"
    "tenancy_console/forms/membership_remove.rs	4"
    "tenancy_console/forms/organization_create.rs	10"
    "tenancy_console/forms/organization_set_status.rs	24"
    "tenancy_console/forms/role_assignment_create.rs	14"
    "tenancy_console/forms/role_assignment_delete.rs	15"
    "tenancy_console/forms/subscription_set_plan.rs	21"
    "tenancy_console/forms/subscription_set_status.rs	21"
    "tenancy_console/forms/tenant_create.rs	21"
    "tenancy_console/forms/tenant_set_status.rs	19"
    "tenancy_console/forms/token_mint.rs	31"
    "tenancy_console/frame.rs	3"
    "tenancy_console/organizations.rs	26"
    "tenancy_console/overview.rs	24"
    "tenancy_console/role_assignments.rs	15"
    "tenancy_console/subscription.rs	7"
    "tenant_admin/forms/group_create.rs	9"
    "tenant_admin/forms/group_delete.rs	18"
    "tenant_admin/forms/membership_add.rs	12"
    "tenant_admin/forms/membership_remove.rs	5"
    "tenant_admin/forms/organization_create.rs	11"
    "tenant_admin/forms/organization_set_status.rs	23"
    "tenant_admin/forms/role_assignment_grant.rs	29"
    "tenant_admin/forms/role_assignment_revoke.rs	15"
    "tenant_admin/frame.rs	3"
    "tenant_admin/oidc_clients.rs	20"
    "tenant_admin/organizations.rs	22"
    "tenant_admin/overview.rs	24"
    "tenant_admin/role_assignments.rs	7"
    "tenant_admin/subscription.rs	10"
    "tenant_admin/users.rs	8"
    "templates/security_center.rs	0"
    "templates/totp.rs	0"
)

# $1: a file path. Echoes "cjk en" (two integers, space-separated).
# RFC 182: every `grep | wc -l` below gets `|| true` -- `grep` exits 1 on
# no match, and under this file's `pipefail`, that is the pipeline's
# reported status even though `wc -l` (which always reads to EOF and never
# exits early) itself succeeds. `wc -l` is not a SIGPIPE risk the way
# `grep -q`/`head` are (it never exits before consuming all input), so the
# only hazard here is the exit-code one `|| true` already closes.
i18n_count_literals() {
    local f="$1" body a lexed n_lines h_lines
    local b1=0 b2=0 h_en=0 h_cjk=0

    # Clause (a): CJK inside an ordinary quoted Rust string literal.
    # UNCHANGED from round 1 -- its only extension this round is the
    # separate HTML-mode CJK pass below, which is additive, not an edit
    # to this code.
    body=$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "$f" | grep -vP '^\s*//' || true)
    a=$(grep -oP '"[^"]*[\x{3040}-\x{30ff}\x{4e00}-\x{9fff}][^"]*"' <<< "$body" | wc -l || true)

    # Clause (b): a two-mode lexer (round 2). NORMAL (ordinary Rust code,
    # including a plain string in full) vs HTML (inside a format!/raw-
    # string HTML fragment, hash-count- and escape-aware, joined across
    # every line the string spans). See the header comment above
    # I18N_FRONTEND_SRC for the design and its named residual gaps.
    lexed=$(awk '
        function find_raw_open(s, start,    rest) {
            rest = substr(s, start)
            if (match(rest, /r#+"/)) {
                g_raw_pos = start + RSTART - 1
                g_raw_len = RLENGTH
                return 1
            }
            return 0
        }
        function find_bare_quote(s, start,    rest, p) {
            rest = substr(s, start)
            p = index(rest, "\"")
            if (p == 0) return 0
            return start + p - 1
        }
        function find_close_plain(s, start,    i, n2, c) {
            n2 = length(s)
            i = start
            while (i <= n2) {
                c = substr(s, i, 1)
                if (c == "\\") { i += 2; continue }
                if (c == "\"") return i
                i += 1
            }
            return 0
        }
        function html_append(seg) {
            if (seg == "") return
            if (html_buf == "") { html_buf = seg; html_start = lineno }
            else html_buf = html_buf " " seg
        }
        function html_flush(    out) {
            if (html_buf != "") {
                out = html_buf
                gsub(/<script[^>]*>.*<\/script>/, "<script></script>", out)
                gsub(/<style[^>]*>.*<\/style>/, "<style></style>", out)
                gsub(/<pre[^>]*>.*<\/pre>/, "<pre></pre>", out)
                print "H\t" html_start "\t" out
            }
            html_buf = ""
        }
        BEGIN { mode = 0; raw = 0; hashes = 0; html_buf = "" }
        /^#\[cfg\(test\)\]/ { html_flush(); exit }
        {
            line = $0
            lineno = FNR
            if (line ~ /^[ \t]*\/\//) next
            n = length(line)
            pos = 1
            while (pos <= n) {
                if (mode == 0) {
                    seek = pos
                    chosen = 0
                    while (1) {
                        has_raw = find_raw_open(line, seek)
                        raw_candidate = has_raw ? g_raw_pos : 0
                        raw_candidate_len = has_raw ? g_raw_len : 0
                        bare_candidate = find_bare_quote(line, seek)
                        if (raw_candidate == 0 && bare_candidate == 0) { chosen = 0; break }
                        if (raw_candidate > 0 && (bare_candidate == 0 || raw_candidate <= bare_candidate)) {
                            chosen = raw_candidate; chosen_kind = "raw"; chosen_len = raw_candidate_len; break
                        }
                        nextc = substr(line, bare_candidate + 1, 1)
                        if (nextc == "<") { chosen = bare_candidate; chosen_kind = "plain"; break }
                        close_at = find_close_plain(line, bare_candidate + 1)
                        if (close_at == 0) { chosen = 0; break }
                        seek = close_at + 1
                    }
                    if (chosen == 0) {
                        if (pos <= n) print "N\t" lineno "\t" substr(line, pos)
                        pos = n + 1
                    } else {
                        if (chosen > pos) print "N\t" lineno "\t" substr(line, pos, chosen - pos)
                        if (chosen_kind == "raw") { hashes = chosen_len - 2; raw = 1; pos = chosen + chosen_len }
                        else { hashes = 0; raw = 0; pos = chosen + 1 }
                        mode = 1; html_buf = ""
                    }
                } else {
                    if (raw) {
                        closer = "\""
                        for (hh = 0; hh < hashes; hh++) closer = closer "#"
                        seg = substr(line, pos)
                        k = index(seg, closer)
                        if (k > 0) {
                            html_append(substr(seg, 1, k - 1)); html_flush()
                            pos = pos + k - 1 + length(closer); mode = 0
                        } else { html_append(seg); pos = n + 1 }
                    } else {
                        closed_at = find_close_plain(line, pos)
                        if (closed_at > 0) {
                            html_append(substr(line, pos, closed_at - pos)); html_flush()
                            pos = closed_at + 1; mode = 0
                        } else {
                            html_append(substr(line, pos)); pos = n + 1; mode = 0; html_flush()
                        }
                    }
                }
            }
        }
        END { html_flush() }
    ' "$f" || true)

    n_lines=$(grep -P '^N\t' <<< "$lexed" || true)
    h_lines=$(grep -P '^H\t' <<< "$lexed" || true)

    # b1: a NORMAL-mode record that is nothing but "..." end to end (a
    # view! text child alone on its own line) -- round 1's original
    # clause (b), unwidened, kept as one of the two NORMAL-mode cases.
    b1=$(printf '%s\n' "$n_lines" \
        | { grep -P '^N\t[0-9]+\t\s*"[^"]*"\s*$' || true; } \
        | sed -E 's/^N\t[0-9]+\t\s*"//; s/"\s*$//' \
        | grep -P '[A-Za-z]{2}' \
        | grep -vP '^[a-z][a-z-]*( [a-z][a-z-]*)*$' \
        | grep -vP '^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$' \
        | wc -l || true)

    # b2: a quoted text node sharing its line with its own tags (round 2's
    # closure of F-A's demonstrated miss, `<th scope="col">"Seq"</th>`).
    b2=$(printf '%s\n' "$n_lines" | while IFS=$'\t' read -r _ _ content; do
        [[ -z "${content:-}" ]] && continue
        { grep -oP '>\s*"[^"<>{}]*"\s*<' <<< "$content" || true; } | while read -r m; do
            bare=$(grep -oP '"[^"]*"' <<< "$m" | sed -E 's/^"//; s/"$//')
            [[ "$bare" =~ [A-Za-z]{2} ]] || continue
            [[ "$bare" =~ ^[a-z][a-z-]*(\ [a-z][a-z-]*)*$ ]] && continue
            [[ "$bare" =~ ^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$ ]] && continue
            echo x
        done
    done | wc -l || true)

    # HTML mode: one pass over >[^<>]*< (no `{}` exclusion -- a node that
    # mixes real prose with an interpolation, `No alerts at unix
    # {now_unix}. Safety attestations...`, must still match end to end;
    # `{...}` runs are stripped before the floor check instead, so a
    # PURE placeholder node stays at zero per D5). Classified English
    # vs CJK after stripping; captured once into a string (not a temp
    # file) and counted twice from it, rather than mutate a counter from
    # inside the pipe's subshell.
    local html_tags
    html_tags=$(printf '%s\n' "$h_lines" | while IFS=$'\t' read -r _ _ content; do
        [[ -z "${content:-}" ]] && continue
        { grep -oP '>[^<>]*<' <<< "$content" || true; } | while read -r m; do
            inner=$(sed -E 's/^>//; s/<$//' <<< "$m")
            trimmed=$(sed -E 's/^\s*//; s/\s*$//; s/  +/ /g' <<< "$inner")
            [[ -z "${trimmed// }" ]] && continue
            stripped=$(sed -E 's/\{[^}]*\}//g' <<< "$trimmed" | sed -E 's/^\s*//; s/\s*$//; s/  +/ /g')
            [[ -z "${stripped// }" ]] && continue
            if grep -qP '[\x{3040}-\x{30ff}\x{4e00}-\x{9fff}]' <<< "$stripped"; then
                echo "cjk"
                continue
            fi
            [[ "$stripped" =~ [A-Za-z]{3} ]] || continue
            [[ "$stripped" =~ ^(\&[a-zA-Z]+\;\ *)+$ ]] && continue
            [[ "$stripped" =~ ^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$ ]] && continue
            echo "en"
        done
    done || true)
    h_en=$(grep -c '^en$' <<< "$html_tags" || true)
    h_cjk=$(grep -c '^cjk$' <<< "$html_tags" || true)

    echo "$((a + h_cjk)) $((b1 + b2 + h_en))"
}

i18n_scanned_files=0
i18n_hit_count=0
i18n_violations=""
i18n_ceiling_matched=""

# Every file in scope is scanned, including files whose count is 0 --
# NOT just files the matcher currently hits. A ceiling entry for a file
# whose real count has since dropped to 0 would otherwise never be
# compared against anything (D5's own failure mode, the one this gate
# exists to close): skipping zero-count files before the ceiling lookup
# is exactly how a ceiling table silently stops being a gate.
while IFS= read -r -d '' file; do
    rel="${file#${I18N_FRONTEND_SRC}/}"
    i18n_scanned_files=$((i18n_scanned_files + 1))
    read -r cjk en <<< "$(i18n_count_literals "$file")"
    total=$((cjk + en))
    [[ "$total" -gt 0 ]] && i18n_hit_count=$((i18n_hit_count + 1))

    ceiling=""
    for entry in "${I18N_CEILINGS[@]}"; do
        IFS=$'\t' read -r crel cceil <<< "$entry"
        if [[ "$crel" == "$rel" ]]; then
            ceiling="$cceil"
            i18n_ceiling_matched="${i18n_ceiling_matched}${crel}\n"
            break
        fi
    done

    if [[ -z "$ceiling" ]]; then
        if [[ "$total" -gt 0 ]]; then
            i18n_violations="${i18n_violations}${rel}: ${total} literal(s) (cjk ${cjk} + en ${en}), NO ceiling entry in I18N_CEILINGS -- new file, must be added\n"
        fi
        # total == 0 and no ceiling entry: the ordinary, unremarkable case.
    elif [[ "$total" -gt "$ceiling" ]]; then
        i18n_violations="${i18n_violations}${rel}: ${total} literal(s) (cjk ${cjk} + en ${en}) EXCEEDS its ceiling of ${ceiling}\n"
    elif [[ "$total" -lt "$ceiling" ]]; then
        i18n_violations="${i18n_violations}${rel}: ${total} literal(s) (cjk ${cjk} + en ${en}) is BELOW its ceiling of ${ceiling} (D5) -- lower I18N_CEILINGS to ${total}\n"
    fi
done < <(find "${I18N_FRONTEND_SRC}/pages" "${I18N_FRONTEND_SRC}/components" \
              "${I18N_FRONTEND_SRC}/admin" "${I18N_FRONTEND_SRC}/templates" \
              "${I18N_FRONTEND_SRC}/tenancy_console" "${I18N_FRONTEND_SRC}/tenant_admin" \
              -name '*.rs' -not -path '*/tests/*' -not -name 'tests.rs' -print0 2>/dev/null)

if [[ "$i18n_scanned_files" -eq 0 ]]; then
    echo "drift-scan: BROKEN -- the RFC 185 i18n-ceiling gate scanned ZERO" >&2
    echo "  files under crates/frontend/src; the scan paths are wrong." >&2
    exit 2
fi

# Staleness, the other half: a ceiling entry naming a file no longer found
# under any of the six scanned directories at all (renamed, moved, or
# deleted) -- distinct from the above, which catches a file that still
# exists but whose count no longer matches.
i18n_ceiling_stale=""
for entry in "${I18N_CEILINGS[@]}"; do
    IFS=$'\t' read -r crel _ <<< "$entry"
    if ! grep -Fxq "$crel" <<< "$(printf '%b' "$i18n_ceiling_matched")"; then
        i18n_ceiling_stale="${i18n_ceiling_stale}${crel}\n"
    fi
done

i18n_violation_count=$(printf '%b' "$i18n_violations" | grep -c . || true)
i18n_stale_count=$(printf '%b' "$i18n_ceiling_stale" | grep -c . || true)

echo "ℹ️   i18n literal ceiling: scanned ${i18n_scanned_files} file(s) under" \
     "crates/frontend/src/{pages,components,admin,templates,tenancy_console,tenant_admin}" \
     "-- ${i18n_hit_count} hit by the matcher, ${#I18N_CEILINGS[@]} ceiling entr(y|ies)," \
     "${i18n_violation_count} violation(s), ${i18n_stale_count} stale ceiling entr(y|ies)"

i18n_failed=0

if [[ -n "$i18n_violations" ]]; then
    echo ""
    echo "RFC 185 §5.2 i18n literal ceiling violation(s):"
    printf '%b' "$i18n_violations" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  A file over its ceiling added a hardcoded natural-language literal" \
       "-- route it through cesauth_core::i18n::lookup(MessageKey, Locale)" \
       "instead. A file below its ceiling (or a new, unlisted file) needs" \
       "I18N_CEILINGS in scripts/drift-scan.sh corrected -- never raised" \
       "(§12), only added or lowered."
    i18n_failed=1
fi

if [[ -n "$i18n_ceiling_stale" ]]; then
    echo ""
    echo "I18N_CEILINGS entr(y|ies) naming a file NOT found under any scanned" \
         "crates/frontend/src subdirectory this run (stale):"
    printf '%b' "$i18n_ceiling_stale" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  The file behind this entry was renamed, moved, or removed --" \
         "remove or correct this entry in I18N_CEILINGS above."
    i18n_failed=1
fi

if [[ "$i18n_failed" -eq 1 ]]; then
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 185 §5.3 screen 5, T7 -- the operator-console negotiation gate.
#
# Twelve routes earned a negotiated locale across five slices (screens
# 1-5); nothing stopped any of them from regressing back to a hardcoded
# `Locale::Ja`, and nothing caught a thirteenth shell-rendering route
# landing without ever negotiating at all. This closes both directions by
# enumerating the population mechanically rather than trusting a count:
# every file under crates/backend/src/routes/admin/{console,tenancy_console}/
# that calls `operator_json_api::shell(` or `leptos_html_shell(` (excluding
# the helper files that define those functions) must also contain
# `resolve_locale`. The expected count is pinned at 13; a route dropping
# out or a new one never starting moves that number, and the gate fails
# either way until the change is deliberate -- in the same commit, with
# the new or reverted route actually negotiating.
# ---------------------------------------------------------------------------

negotiation_scanned=0
negotiation_ok=0
negotiation_pinned=""

while IFS= read -r -d '' file; do
    case "$file" in
        */routes/leptos_shell.rs|*/routes/admin/operator_json_api.rs) continue ;;
    esac
    grep -q "operator_json_api::shell(\|leptos_html_shell(" "$file" || continue
    negotiation_scanned=$((negotiation_scanned + 1))
    rel="${file#${REPO_ROOT}/}"
    if grep -q "resolve_locale" "$file"; then
        negotiation_ok=$((negotiation_ok + 1))
    else
        negotiation_pinned="${negotiation_pinned}${rel}\n"
    fi
done < <(find "${REPO_ROOT}/crates/backend/src/routes/admin/console" \
               "${REPO_ROOT}/crates/backend/src/routes/admin/tenancy_console" \
               -name "*.rs" -print0)

echo "ℹ️   operator console negotiation: scanned ${negotiation_scanned} shell-rendering" \
     "route file(s) -- ${negotiation_ok} negotiating, want 13"

if [[ "$negotiation_scanned" -ne 13 ]]; then
    echo ""
    echo "operator console negotiation: scanned ${negotiation_scanned} shell-rendering" \
         "route(s), expected exactly 13 -- a route started or stopped calling" \
         "operator_json_api::shell(/leptos_html_shell( since this gate was pinned."
    echo ""
    echo "  Update the pinned count (13, just above this check in" \
         "scripts/drift-scan.sh) in the SAME commit as whatever route" \
         "change moved it, with the new or remaining route(s) actually" \
         "negotiating -- never raise or lower it to paper over a regression."
    exit 1
fi

if [[ -n "$negotiation_pinned" ]]; then
    echo ""
    echo "shell-rendering route(s) that do NOT call resolve_locale (still" \
         "pinned to a hardcoded Locale):"
    printf '%b' "$negotiation_pinned" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  Either this route is meant to negotiate and a conversion" \
         "regressed, or it is a deliberately-pinned route this gate's" \
         "expected-13 count must then exclude -- named here, not silently" \
         "dropped."
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 111 slice A, T6 -- the timestamp-rendering gate. G1 ruled the census
# population at 23 (crates/frontend/src/**, structurally re-derived from
# every `i64`/`UnixSeconds`/`Option<...>` field declaration workspace-wide,
# cross-referenced against field accesses, then hand-filtered for false
# positives -- see .git-exclude/reviewed/111-formatter-g1-decision.md).
#
# Re-deriving that full structural census on every run is not what this
# gate does -- it would reintroduce the same false-positive judgement calls
# (booleans and counters sharing a field name with an unrelated i64 field)
# that only a human read of each hit resolved. Instead it pins the two
# things that ARE exactly mechanical: how many call sites name the
# canonical formatter, and in which files, scoped to this slice's 15 files
# (excluding `pages/security_center.rs` and `templates/security_center.rs`,
# which the census's own §1.4 found already conforming -- a different,
# pre-existing population this gate does not re-litigate).
#
# "Sites" (23, the census's own count) and "calls" (24, mechanical) differ
# by exactly one case: `pages/sessions.rs`'s single deleted `format_ts`
# function is one census site but now two field-level calls
# (`created_at`, `last_seen_at`). The gate pins the mechanical number.
#
# Round-2 correction to the G1 ruling's own text: it says "11 files";
# a direct file-list count (below) gives 15, not 11. Verified by listing
# every file containing a non-test call to the formatter and counting --
# reported rather than silently matched to the ruling's figure.
#
# RFC 189 slice C moved the pin from 26/17 to 25/16: the unreachable tenant
# list and tenant page templates were removed with their calls, and the
# browser app's tenant page added its own six.
# ---------------------------------------------------------------------------

declare -a TIMESTAMP_RENDERING_EXEMPT=(
    "tenant_admin/forms/role_assignment_grant.rs	input.expires_at	String, not i64/UnixSeconds -- raw operator-typed text echoed back on a confirm screen, never parsed to a timestamp; never in the i64 census at all"
    "tenancy_console/forms/role_assignment_create.rs	input.expires_at	same -- String"
    "tenant_admin/invitations.rs	inv.expires_at, inv.revoked_at	read only for arithmetic (hours-until-expiry) and an is_some() check; rendered value is a translated \"expires in N hours\" string, never the raw field"
    "tenant_admin/deletions.rs	req.scheduled_at	same -- arithmetic only (days-until), rendered as a translated \"scheduled in N days\" string"
    "admin/tests.rs	various fixtures	test-only literals, not render sites"
)

ts_files_list=""
ts_total_calls=0
while IFS= read -r -d '' file; do
    rel="${file#${REPO_ROOT}/}"
    case "$rel" in
        */tests.rs|*/pages/security_center.rs|*/templates/security_center.rs) continue ;;
    esac
    n=$(grep -c "format_unix_as_iso8601(" "$file" || true)
    [[ "$n" -eq 0 ]] && continue
    ts_total_calls=$((ts_total_calls + n))
    ts_files_list="${ts_files_list}${rel}\n"
done < <(grep -rlZ "format_unix_as_iso8601(" "${REPO_ROOT}/crates/frontend/src")

ts_files_count=$(printf '%b' "$ts_files_list" | grep -c . || true)

echo "ℹ️   timestamp rendering: ${ts_total_calls} canonical-formatter call(s)" \
     "across ${ts_files_count} file(s) (want 25 / 16; census population 23," \
     "RFC 111 slice A), ${#TIMESTAMP_RENDERING_EXEMPT[@]} named exemptions"

ts_failed=0

from_unix_hits=$(grep -rn "from_unix_timestamp" "${REPO_ROOT}/crates/frontend/src" | grep -c . || true)
hand_rolled_hits=$(grep -rnE '\{:0?4\}-\{:0?2\}-\{:0?2\}' "${REPO_ROOT}/crates/frontend/src" | grep -c . || true)

if [[ "$from_unix_hits" -ne 0 ]] || [[ "$hand_rolled_hits" -ne 0 ]]; then
    echo ""
    echo "timestamp rendering: structural half failed -- ${from_unix_hits}" \
         "from_unix_timestamp hit(s), ${hand_rolled_hits} hand-rolled" \
         "YYYY-MM-DD-shaped format string(s) found under crates/frontend/src" \
         "(want 0 for both). A per-file legacy formatter has regrown --" \
         "convert the call site(s) to cesauth_core::util::format_unix_as_iso8601" \
         "instead of adding a new local formatter."
    ts_failed=1
fi

# The RFC 111 amendment's own finding (round 2): a raw `{ts}`/`.field`
# interpolation matches NEITHER of the two greps above -- that is exactly
# how the defect went unseen from 0.73.0 through 0.106.0. This checks
# every field name the census itself names across its 23 sites (16
# distinct names -- round 2's list omitted `ts`, `last_verified_at` and
# `previous_taken_at`, found in round 3 by checking the vocabulary
# against the census table itself rather than trusting the list already
# written): every dot-access of one of them under crates/frontend/src
# must be wrapped by the canonical formatter within a few lines, be an
# arithmetic/comparison read (the exemption class), or be a named
# TIMESTAMP_RENDERING_EXEMPT site. This is the census's own vocabulary,
# not a generically "known" one -- a genuinely new field under an unknown
# name is still outside what this check can see; see T6's round-2 report
# §6 for what is and is not claimed.
KNOWN_TIMESTAMP_FIELDS=(created_at updated_at occurred_at raised_at
    granted_at expires_at trial_ends_at current_period_end started_at
    joined_at last_seen_at scheduled_at revoked_at ts last_verified_at
    previous_taken_at)

# A window, not the same line: the common pattern is
# `match x.field { Some(t) => format_unix_as_iso8601(t), ... }`, where the
# formatter call is one or more lines below the field access, inside the
# match arm -- checking only the hit's own line reproduced false positives
# on every one of this slice's own Option<...> conversions.
ts_exempt_raw=$(printf '%s\n' "${TIMESTAMP_RENDERING_EXEMPT[@]}")
ts_raw_hits=$(KNOWN_FIELDS="${KNOWN_TIMESTAMP_FIELDS[*]}" TS_EXEMPT_RAW="$ts_exempt_raw" \
    python3 - "${REPO_ROOT}" <<'PYEOF'
import os, re, sys

repo_root = sys.argv[1]
src_root = os.path.join(repo_root, "crates", "frontend", "src")
fields = os.environ["KNOWN_FIELDS"].split()
skip_names = ("tests.rs", "security_center.rs")
arith_ctx = re.compile(r'(\.cmp\(|\bis_some\(|\bis_none\(|/\s*3600|/\s*86400|\s[<>]=?\s)')

exempt = []
for line in os.environ.get("TS_EXEMPT_RAW", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t")
    if len(parts) >= 2:
        exempt.append((parts[0], parts[1]))

hits = []
for dirpath, _, filenames in os.walk(src_root):
    for fn in filenames:
        if not fn.endswith(".rs") or fn in skip_names:
            continue
        path = os.path.join(dirpath, fn)
        rel = os.path.relpath(path, repo_root)
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
        for field in fields:
            pat = re.compile(r'\.' + re.escape(field) + r'\b')
            for i, line in enumerate(lines):
                if not pat.search(line):
                    continue
                window = "".join(lines[i:i + 4])
                if "format_unix_as_iso8601" in window:
                    continue
                if arith_ctx.search(line.rstrip("\n")):
                    continue
                if any(ex_file in rel and field in ex_field for ex_file, ex_field in exempt):
                    continue
                hits.append(f"{rel}:{i+1}: .{field}")

print("\n".join(sorted(set(hits))))
PYEOF
)

if [[ -n "$ts_raw_hits" ]]; then
    echo ""
    echo "timestamp rendering: raw (unformatted) access(es) of a known" \
         "timestamp field found -- neither wrapped by" \
         "cesauth_core::util::format_unix_as_iso8601, an arithmetic/" \
         "comparison read, nor a named TIMESTAMP_RENDERING_EXEMPT entry:"
    echo ""
    printf '%b' "$ts_raw_hits" | sort -u | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  Either wrap this call site in" \
         "cesauth_core::util::format_unix_as_iso8601, or -- if it is" \
         "genuinely read-only arithmetic or a non-timestamp field that" \
         "happens to share this name -- add a TIMESTAMP_RENDERING_EXEMPT" \
         "entry naming why, in the same commit."
    ts_failed=1
fi

if [[ "$ts_total_calls" -ne 25 ]] || [[ "$ts_files_count" -ne 16 ]]; then
    echo ""
    echo "timestamp rendering: ${ts_total_calls} call(s) across" \
         "${ts_files_count} file(s), expected exactly 25 calls across 16" \
         "files -- a conversion reverted, a new raw-epoch render site" \
         "landed, or a genuinely new conforming site was added since this" \
         "gate was pinned. Current file list:"
    echo ""
    printf '%b' "$ts_files_list" | sort | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  If a site reverted: convert it back and re-run. If a new" \
         "conforming site was added deliberately: update the pinned 25/16" \
         "(just above this check in scripts/drift-scan.sh) in the SAME" \
         "commit, and add a TIMESTAMP_RENDERING_EXEMPT entry instead if the" \
         "new site is a String/arithmetic-only field that should never have" \
         "been counted at all."
    ts_failed=1
fi

ts_exempt_stale=""
for entry in "${TIMESTAMP_RENDERING_EXEMPT[@]}"; do
    IFS=$'\t' read -r ex_file ex_fields _ <<< "$entry"
    # "various fixtures" (the test-fixtures entry) names no concrete
    # field -- nothing to re-check live, by design, not a staleness gap.
    [[ "$ex_fields" == *"various"* ]] && continue
    found=0
    IFS=',' read -ra fields <<< "$ex_fields"
    for raw_field in "${fields[@]}"; do
        field="$(echo "$raw_field" | sed -E 's/^\s+|\s+$//g; s/^[a-zA-Z_][a-zA-Z0-9_]*\.//')"
        [[ -z "$field" ]] && continue
        if grep -q "\.${field}\b" "${REPO_ROOT}/crates/frontend/src/${ex_file}" 2>/dev/null; then
            found=1
        fi
    done
    if [[ "$found" -eq 0 ]]; then
        ts_exempt_stale="${ts_exempt_stale}${ex_file}: ${ex_fields}\n"
    fi
done

if [[ -n "$ts_exempt_stale" ]]; then
    echo ""
    echo "TIMESTAMP_RENDERING_EXEMPT entr(y|ies) whose named field(s) no" \
         "longer appear in the named file (stale exemption):"
    printf '%b' "$ts_exempt_stale" | while IFS= read -r line; do [[ -n "$line" ]] && echo "    $line"; done
    echo ""
    echo "  The field was renamed, removed, or the file moved -- update or" \
         "remove this TIMESTAMP_RENDERING_EXEMPT entry rather than leaving a" \
         "pre-authorised exclusion nobody is reviewing."
    ts_failed=1
fi

if [[ "$ts_failed" -eq 1 ]]; then
    exit 1
fi

# ---------------------------------------------------------------------------
# RFC 188 Phase 1, T8/G2 (`.git-exclude/reviewed/188-phase1-g1-g2-decisions.md`):
# the schema<->verifier column-coverage gate. Every column
# `audit_events` actually has (bucket 1, derived from the migrations --
# never hand-listed) must land in exactly one of three buckets: the
# seven cross-checked columns (bucket 2, derived from verifier.rs's own
# `CROSS_CHECKED_COLUMNS` const -- never hand-copied, per G2's explicit
# instruction), the eight chain-hash inputs (bucket 3, pinned), or
# `created_at` (bucket 4, pinned, declared uncovered by design).
#
# Buckets 3 and 4 are pinned rather than derived -- two alternatives
# were tried and rejected (G2 ruling): parsing `compute_chain_hash`'s
# signature derives only 6 of the 8 chain-input names (it omits
# `payload`, whose bytes feed `payload_hash`, and `chain_hash`, the
# stored output column) and would still need a human to add the other
# two by hand -- looking derived while still needing a decision for 2 of
# 8 names; and computing chain inputs as "whatever's left"
# (all - cross_checked - uncovered) would make any new column become a
# chain input by construction, silently hiding the exact case this gate
# exists to catch -- a new column must land in NO bucket by default, not
# fall into one.
# ---------------------------------------------------------------------------

declare -a CHAIN_INPUT_COLUMNS=(seq id ts kind payload payload_hash previous_hash chain_hash)
declare -a DECLARED_UNCOVERED_COLUMNS=(created_at)

audit_columns_py_out=$(python3 - "${REPO_ROOT}" "${CHAIN_INPUT_COLUMNS[*]}" "${DECLARED_UNCOVERED_COLUMNS[*]}" <<'PYEOF'
import re, sys, glob

repo_root, chain_inputs_raw, declared_uncovered_raw = sys.argv[1], sys.argv[2], sys.argv[3]
chain_inputs = chain_inputs_raw.split()
declared_uncovered = declared_uncovered_raw.split()

create_cols = []
alter_cols = []
for f in sorted(glob.glob(f"{repo_root}/migrations/*.sql")):
    with open(f) as fh:
        text = fh.read()
    m = re.search(r'CREATE TABLE audit_events\s*\((.*?)\n\);', text, re.DOTALL)
    if m:
        for line in m.group(1).splitlines():
            line = line.split('--')[0].strip()
            mm = re.match(r'([A-Za-z_][A-Za-z0-9_]*)\s+(INTEGER|TEXT)\b', line)
            if mm:
                create_cols.append(mm.group(1))
    for mm in re.finditer(r'ALTER TABLE audit_events ADD COLUMN\s+([A-Za-z_][A-Za-z0-9_]*)', text):
        alter_cols.append(mm.group(1))
all_columns = create_cols + alter_cols

with open(f"{repo_root}/crates/core/src/audit/verifier.rs") as fh:
    vtext = fh.read()
m = re.search(r'pub const CROSS_CHECKED_COLUMNS: \[&str; \d+\] = \[(.*?)\];', vtext, re.DOTALL)
if not m:
    print("FAIL could not find CROSS_CHECKED_COLUMNS const in verifier.rs")
    sys.exit(0)
cross_checked = re.findall(r'"([a-zA-Z_]+)"', m.group(1))

print(f"INFO audit column coverage: {len(all_columns)} column(s) in audit_events -- "
      f"{len(chain_inputs)} chain input(s), {len(cross_checked)} cross-checked, "
      f"{len(declared_uncovered)} declared uncovered ({', '.join(declared_uncovered)})")

for col in all_columns:
    buckets = []
    if col in chain_inputs: buckets.append("chain_input")
    if col in cross_checked: buckets.append("cross_checked")
    if col in declared_uncovered: buckets.append("declared_uncovered")
    if len(buckets) == 0:
        print(f"FAIL column {col!r} is in NONE of the three buckets -- a new column landed with no decision")
    elif len(buckets) > 1:
        print(f"FAIL column {col!r} is in {len(buckets)} buckets ({', '.join(buckets)}) -- a contradiction")

for name, bucket in (list((c, "chain_input") for c in chain_inputs)
                     + list((c, "declared_uncovered") for c in declared_uncovered)
                     + list((c, "cross_checked") for c in cross_checked)):
    if name not in all_columns:
        print(f"FAIL {bucket} column {name!r} is declared but no longer in the schema (staleness)")
PYEOF
)

audit_columns_info=$(printf '%s\n' "$audit_columns_py_out" | grep '^INFO ' | sed 's/^INFO //')
audit_columns_fails=$(printf '%s\n' "$audit_columns_py_out" | grep '^FAIL ' || true)

echo "ℹ️   ${audit_columns_info}"

audit_columns_failed=0
if [[ -n "$audit_columns_fails" ]]; then
    echo ""
    printf '%s\n' "$audit_columns_fails" | sed 's/^FAIL /  FAIL: /'
    audit_columns_failed=1
fi

if [[ "$audit_columns_failed" -eq 1 ]]; then
    exit 1
fi

# ---------------------------------------------------------------------------
# Documentation self-containment (owner's instruction 2026-11-14; the rule is
# in docs/src/expert/contributing.md §Documentation self-containment).
#
# Normative content that tracked files depend on must live in a tracked file.
# `.git-exclude/` is deliberately private and git tracks none of it, so a
# definition reachable only from there is unresolvable for any reader of this
# repository. The 2026-11-14 audit found `Tier · Category` on 64 RFC headers
# with neither label defined in-repo: Category A-D lived only in the untracked
# assurance strategy's §6, and P0-P3 was defined nowhere at all. ADR-020 now
# carries both.
#
# Two halves, both cheap:
#   1. ADR-020 still exists and still carries the definitions 64 RFC headers
#      resolve against. Deleting or gutting it silently re-opens the defect.
#   2. No tracked file cites .git-exclude/specs/ or .git-exclude/roles/ by
#      path -- the two normative directories. Zero do today, so this is a
#      regression guard, green on arrival.
#
# Evidence pointers (.git-exclude/review-request/, .git-exclude/reviewed/) are
# deliberately NOT forbidden: their conclusions are summarised in the ROADMAP
# row, the CHANGELOG entry or the RFC outcome, and that summary is what makes
# the pointer acceptable. 154 such citations exist and are allowed by the rule.
#
# RFC 182: the greps below use here-strings or file arguments, never a pipe
# into a short-circuiting reader, so a match cannot become a miss.
# ---------------------------------------------------------------------------

SELFCONTAIN_ADR="${REPO_ROOT}/docs/src/expert/adr/020-security-assurance-posture.md"
selfcontain_failed=0

if [[ ! -f "$SELFCONTAIN_ADR" ]]; then
    echo "❌  ADR-020 is missing: docs/src/expert/adr/020-security-assurance-posture.md" >&2
    echo "    64 RFC headers carry \`Tier · Category\` and resolve against it." >&2
    echo "    See docs/src/expert/contributing.md §Documentation self-containment." >&2
    selfcontain_failed=1
else
    selfcontain_missing=""
    # The four Category MEANINGS and the four direction verbs -- not the
    # labels "Category A".."Category D", which the ADR writes as table cells
    # (`| **A** |`). Chosen by measuring the document rather than by assuming
    # its wording: the first version of this list asserted four strings the
    # ADR does not contain, which is this project's own
    # check-it-exists-before-naming-it rule, broken inside the gate meant to
    # enforce documentation integrity.
    for token in "Must implement now" "Implement soon" "Pilot only" \
                 "Defer / do not adopt" \
                 "Adopt" "Pilot" "Defer" "Reject for now"; do
        if ! grep -qF -- "$token" "$SELFCONTAIN_ADR"; then
            selfcontain_missing="${selfcontain_missing}${token}\n"
        fi
    done
    if [[ -n "$selfcontain_missing" ]]; then
        echo "❌  ADR-020 no longer carries the definition(s) the RFC corpus resolves" >&2
        echo "    against -- missing:" >&2
        printf '%b' "$selfcontain_missing" | while IFS= read -r l; do [[ -n "$l" ]] && echo "      $l" >&2; done
        selfcontain_failed=1
    fi
fi

# Half 2: no tracked file may cite a normative .git-exclude directory by path.
# Two files are excluded by construction, not by list: this script (which must
# name the pattern it greps for) and contributing.md (the rule's own home,
# which must be able to state what it forbids). That self-referential match is
# a hazard this project has now hit three times -- the `inner_html` and `lang=`
# assertions before it -- so it is handled here rather than by weakening the
# pattern. Any OTHER file matching is a real violation.
selfcontain_hits=$(git -C "$REPO_ROOT" grep -In -e '\.git-exclude/specs/' -e '\.git-exclude/roles/' \
                     -- . ':(exclude)scripts/drift-scan.sh' \
                        ':(exclude)docs/src/expert/contributing.md' 2>/dev/null || true)
selfcontain_hit_count=$(grep -c . <<< "$selfcontain_hits" || true)
[[ -z "$selfcontain_hits" ]] && selfcontain_hit_count=0

if [[ "$selfcontain_hit_count" -ne 0 ]]; then
    echo "❌  tracked file(s) cite a normative .git-exclude directory by path:" >&2
    printf '%s\n' "$selfcontain_hits" | while IFS= read -r l; do [[ -n "$l" ]] && echo "    $l" >&2; done
    echo "" >&2
    echo "    .git-exclude/ is untracked, so this is unresolvable for any reader" >&2
    echo "    of the repository. Move the content into a tracked document (an ADR)" >&2
    echo "    and cite that. Evidence pointers to review-request/ and reviewed/" >&2
    echo "    remain allowed -- see contributing.md §Documentation self-containment." >&2
    selfcontain_failed=1
fi

if [[ "$selfcontain_failed" -eq 1 ]]; then
    selfcontain_state="DEFECT (see above)"
else
    selfcontain_state="ADR-020 present with all 8 definition tokens"
fi
echo "ℹ️   documentation self-containment: ${selfcontain_state}," \
     "${selfcontain_hit_count} tracked citation(s) of a normative .git-exclude path (want 0)"

if [[ "$selfcontain_failed" -eq 1 ]]; then
    exit 1
fi

# ---------------------------------------------------------------------------
# Private document manifest (docs/src/expert/private-document-manifest.md).
#
# `.git-exclude/` is untracked, so a private document can quietly become an
# authority no reader of this repository can reach. It has happened: the
# Category A-D taxonomy was a header field on 64 RFCs with its definition only
# in a private strategy. The manifest classifies every such document; this
# check makes the classification mandatory rather than aspirational.
#
# Three assertions, and the FIRST runs everywhere while the other two need the
# directory present:
#   1. Every `extracted` / `partial` row names an in-repo document that
#      EXISTS. Runs in CI, where .git-exclude/ is absent.
#   2. Every top-level entry under specs/, roles/, rules/ has a manifest row
#      -- a new private document cannot become an authority silently.
#   3. Every manifest row's path still exists -- a row for a deleted document
#      is a stale classification, the E6_BEARER_LEGACY_EXEMPT discipline.
#
# .git-exclude/ is absent in CI by construction (.git/info/exclude), so 2 and 3
# are skipped there -- and the skip is REPORTED, never silent. RFC 183's own
# `if [[ -f ]]` wrapper taught this project that a gate which vanishes quietly
# is worse than one that fails: the Verus drift check could be disabled by
# deleting the file it policed.
# ---------------------------------------------------------------------------

PRIVDOC_MANIFEST="${REPO_ROOT}/docs/src/expert/private-document-manifest.md"
privdoc_failed=0
privdoc_rows=0
privdoc_mode="full"

if [[ ! -f "$PRIVDOC_MANIFEST" ]]; then
    echo "❌  the private document manifest is missing:" >&2
    echo "    docs/src/expert/private-document-manifest.md" >&2
    echo "    See contributing.md §Documentation self-containment." >&2
    privdoc_failed=1
else
    # Parse rows: | `path` | `class` | `target-or-dash` | notes |
    privdoc_parsed=$(grep -oP '^\| `[^`]+` \| `(extracted|partial|provenance)` \| [^|]*\|' \
                       "$PRIVDOC_MANIFEST" || true)
    privdoc_rows=$(grep -c . <<< "$privdoc_parsed" || true)
    [[ -z "$privdoc_parsed" ]] && privdoc_rows=0

    if [[ "$privdoc_rows" -eq 0 ]]; then
        echo "❌  the private document manifest parsed ZERO rows -- the table shape" >&2
        echo "    changed and this check is now blind. Fix the parser with it." >&2
        privdoc_failed=1
    fi

    # 1. every extracted/partial row's in-repo authority must exist.
    privdoc_missing_target=""
    while IFS= read -r row; do
        [[ -z "$row" ]] && continue
        case "$row" in
            *'`extracted`'*|*'`partial`'*) : ;;
            *) continue ;;
        esac
        target=$(sed -E 's/^\| `[^`]+` \| `[a-z]+` \| *//; s/ *\|$//; s/^`//; s/`$//' <<< "$row")
        if [[ "$target" == "—" || -z "$target" ]]; then
            privdoc_missing_target="${privdoc_missing_target}${row} (no in-repo authority named)\n"
        elif [[ ! -e "${REPO_ROOT}/${target}" ]]; then
            privdoc_missing_target="${privdoc_missing_target}${target} (named as authority, does not exist)\n"
        fi
    done <<< "$privdoc_parsed"

    if [[ -n "$privdoc_missing_target" ]]; then
        echo "❌  manifest row(s) name an in-repo authority that is missing:" >&2
        printf '%b' "$privdoc_missing_target" | while IFS= read -r l; do [[ -n "$l" ]] && echo "    $l" >&2; done
        privdoc_failed=1
    fi

    # 2 + 3 need the private tree on disk.
    if [[ ! -d "${REPO_ROOT}/.git-exclude" ]]; then
        privdoc_mode="in-repo half only (.git-exclude/ absent -- expected in CI)"
    else
        privdoc_listed=$(grep -oP '^\| `\K[^`]+' "$PRIVDOC_MANIFEST" || true)
        privdoc_unlisted=""
        privdoc_stale=""
        for dir in specs roles rules; do
            [[ -d "${REPO_ROOT}/.git-exclude/${dir}" ]] || continue
            while IFS= read -r entry; do
                [[ -z "$entry" ]] && continue
                rel="${dir}/$(basename "$entry")"
                if ! grep -Fxq "$rel" <<< "$privdoc_listed"; then
                    privdoc_unlisted="${privdoc_unlisted}${rel}\n"
                fi
            done < <(find "${REPO_ROOT}/.git-exclude/${dir}" -mindepth 1 -maxdepth 1)
        done
        while IFS= read -r rel; do
            [[ -z "$rel" ]] && continue
            [[ -e "${REPO_ROOT}/.git-exclude/${rel}" ]] || privdoc_stale="${privdoc_stale}${rel}\n"
        done <<< "$privdoc_listed"

        if [[ -n "$privdoc_unlisted" ]]; then
            echo "❌  private document(s) with NO manifest row:" >&2
            printf '%b' "$privdoc_unlisted" | while IFS= read -r l; do [[ -n "$l" ]] && echo "    $l" >&2; done
            echo "" >&2
            echo "    Classify each in docs/src/expert/private-document-manifest.md before" >&2
            echo "    anything in the repository relies on it. An unclassified private" >&2
            echo "    document is how a taxonomy came to govern 64 RFC headers with its" >&2
            echo "    definition unreachable." >&2
            privdoc_failed=1
        fi
        if [[ -n "$privdoc_stale" ]]; then
            echo "❌  manifest row(s) naming a private document that no longer exists:" >&2
            printf '%b' "$privdoc_stale" | while IFS= read -r l; do [[ -n "$l" ]] && echo "    $l" >&2; done
            echo "    Remove the row, or correct the path." >&2
            privdoc_failed=1
        fi
    fi
fi

echo "ℹ️   private document manifest: ${privdoc_rows} row(s) classified," \
     "in-repo authorities all present, ${privdoc_mode}"

if [[ "$privdoc_failed" -eq 1 ]]; then
    exit 1
fi

if [[ "$selfcontain_failed" -eq 1 ]]; then
    exit 1
fi

# ---------------------------------------------------------------------------
# 0.111.0 handoff -- curve25519-dalek backend-serial check.
#
# RUSTSEC-2026-0620 is an AVX-512 arithmetic bug in curve25519-dalek's
# "simd" backend (our resolved range, 4.0.0-4.1.3), reachable only when
# both `curve25519_dalek_backend="simd"` and `nightly` are compiled in --
# this workspace's ordinary builds are stable-pinned and never satisfy
# the second half, so .cargo/config.toml's `serial` pin here is backend
# alignment with wasm32 production, not closure of a live exposure (see
# .cargo/audit.toml for the full correction, round 2 review R1). .cargo/
# config.toml pins the host build to `--cfg curve25519_dalek_backend=
# "serial"` via an x86_64-scoped `rustflags` entry -- scoped rather than
# global so it doesn't fight wasm32's own CI flags, which already compile
# "serial" unconditionally because curve25519-dalek's build.rs never
# considers "simd" capable off x86_64. This check reads the compiled
# fact itself -- the build script's own emitted cfg output -- rather
# than trusting that the config file is present and assuming it is
# honoured; a flag that silently stopped applying would leave the pin
# file in place while a different backend compiled again.
#
# Two build-directory layouts are matched because this project has
# actually observed both: an older Cargo lays the build out as
# `build/<crate>-<hash>/output`; a newer one (confirmed locally with
# cargo 1.102.0-nightly via `fuzz/`) uses `build/<crate>/<hash>/run/
# stdout` with no file literally named `output` anywhere in the tree --
# the round 1 review's warning that a toolchain bump could silently
# convert this into the vacuous branch even with a build present is not
# hypothetical; it already reproduces on a toolchain installed in this
# repo's own environment.
# ---------------------------------------------------------------------------

backend_checked=0
backend_bad=""
# Both target dirs: the workspace's own, and fuzz/'s. cargo-fuzz builds into
# fuzz/target, and that is the ONE build in this repo that compiles the
# vulnerable AVX-512 arm at all (it is the only job on nightly, and the arm is
# `#[cfg(all(..., nightly))]`), so leaving it out would scan every build that
# was never at risk and skip the one that was.
for backend_root in "${REPO_ROOT}/target" "${REPO_ROOT}/fuzz/target"; do
    [[ -d "$backend_root" ]] || continue
    while IFS= read -r outfile; do
        [[ -z "$outfile" ]] && continue
        backend_checked=$((backend_checked + 1))
        if ! grep -q 'curve25519_dalek_backend="serial"' "$outfile"; then
            backend_bad="${backend_bad}${outfile}\n"
        fi
    done < <(find "$backend_root" -type f \
                  \( -path '*/build/curve25519-dalek-*/output' \
                  -o -path '*/build/curve25519-dalek/*/output' \
                  -o -path '*/build/curve25519-dalek/*/run/stdout' \) \
                  2>/dev/null)
done

config_pin_present=0
if grep -q 'curve25519_dalek_backend="serial"' "${REPO_ROOT}/.cargo/config.toml" 2>/dev/null; then
    config_pin_present=1
fi

# The fuzz job's pin lives in an env var on its own step, because an
# environment RUSTFLAGS overrides `target.*.rustflags` from
# .cargo/config.toml rather than merging with it -- so .cargo/config.toml's
# pin does not reach that build and this is the only thing that does.
# Always checkable, never vacuous: a text assertion on a workflow file.
# Round 2 of 0.111.0 fixed the build; this is what keeps it fixed.
# Match the line that actually SETS it, not the cfg string anywhere in the
# file -- fuzz.yml's own comments explain the pin and would satisfy a
# whole-file grep even with the env line deleted.
if ! grep -qE '^[[:space:]]*RUSTFLAGS:.*curve25519_dalek_backend="serial"' \
        "${REPO_ROOT}/.github/workflows/fuzz.yml" 2>/dev/null; then
    echo "❌  .github/workflows/fuzz.yml no longer sets RUSTFLAGS with" \
         "curve25519_dalek_backend=\"serial\" (RUSTSEC-2026-0620). That job" \
         "is the only one in this repo that installs nightly, and the" \
         "vulnerable AVX-512 arm is gated on cfg(nightly), so it is the only" \
         "build that compiles the bug. .cargo/config.toml's pin does NOT" \
         "cover it -- cargo-fuzz sets its own RUSTFLAGS, and an environment" \
         "RUSTFLAGS makes Cargo ignore target.*.rustflags entirely." >&2
    exit 1
fi

if [[ "$backend_checked" -eq 0 ]]; then
    if [[ "$config_pin_present" -eq 1 ]]; then
        echo "ℹ️   curve25519-dalek backend: 0 build artifact(s) found under" \
             "target/ (absent or clean) -- this run only verified that" \
             ".cargo/config.toml still carries the x86_64 serial-backend" \
             "pin's text, NOT that any compiled artifact actually honoured" \
             "it. A CI run with no prior build step takes this branch on" \
             "every invocation; see .github/workflows/drift-scan.yml for" \
             "the \`cargo check\` step that gives this check something to" \
             "read instead."
    else
        echo "❌  curve25519-dalek backend: 0 build artifact(s) found under" \
             "target/, AND .cargo/config.toml no longer carries the" \
             "curve25519_dalek_backend=\"serial\" x86_64 rustflags pin" \
             "text (RUSTSEC-2026-0620 mitigation) -- this check verified" \
             "neither the compiled fact nor the config line." >&2
        exit 1
    fi
elif [[ -n "$backend_bad" ]]; then
    echo "❌  curve25519-dalek compiled with a backend other than \"serial\"" \
         "(RUSTSEC-2026-0620 -- AVX-512 arithmetic bug, reachable only" \
         "under nightly) in:" >&2
    printf '%b' "$backend_bad" | while IFS= read -r l; do [[ -n "$l" ]] && echo "    $l" >&2; done
    echo "" >&2
    echo "    Check .cargo/config.toml's x86_64 rustflags entry is still" \
         "present and still takes effect -- run \`cargo clean -p" \
         "curve25519-dalek && cargo build\` and re-read the new build" \
         "artifact. An environment RUSTFLAGS (e.g. cargo-fuzz) overrides" \
         "this file's target.*.rustflags rather than merging with it --" \
         "see .github/workflows/fuzz.yml for how that build pins serial" \
         "instead." >&2
    exit 1
else
    echo "ℹ️   curve25519-dalek backend: ${backend_checked} build artifact(s)" \
         "under target/, all \"serial\" (RUSTSEC-2026-0620 mitigation holds)"
fi

echo "drift-scan: clean — no stale phrases detected."
