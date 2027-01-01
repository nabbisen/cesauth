# Releasing

Rules for making a release of cesauth. The levels are explained in short
here; `ROADMAP.md` states what is planned.

**Only the owner authorizes a tag.** Everything else can be prepared before
that. `1.0.0` needs the owner's confirmation and sufficient test coverage; it
has not been decided.

## Version level

**The next release is a minor (`X.Y+1.0`) unless someone argues otherwise in
the handoff.** Nobody has to justify a minor.

| Level | When |
|---|---|
| **Patch** | Something was broken and now is not, or the change is internal, **and** nobody has to change anything on their side |
| **Minor** | Anything new: a route, a migration, a public type in `core`, a permission, a setting, a removed or renamed address, a higher minimum Rust version |
| **Major** | Not used while the version is `0.y.z` |

- The question is *who must change their code or configuration*, not how large
  the change is. If a fix makes callers send something they did not have to
  send before, it is a minor.
- A mix of a fix and something new is a minor.
- The level is decided when the handoff is written, not at the release.

The default is this way round because a version that is too small hides a
breaking change, and a tag cannot be corrected. A version that is too large
costs nothing.

## Steps

1. **Check that it is ready.** All [checks](./contributing.md#running-tests)
   have passed in CI on the commit that would ship, and the implementer has
   shown each new test failing without its fix. The reviewer reads the code
   and that evidence. A readiness report says what would ship and what is
   open. It contains no commands for releasing.
2. **Push the code** and wait for CI. This gives the size of the Worker
   before the version changes.
3. **Change the version and write the changelog entry**, as a separate
   commit.
4. **Measure the Worker** at that commit. The version is part of the compiled
   file, so a figure taken earlier belongs to another build.
5. **Push the release commit** by itself. CI builds only the last commit of
   each push, so pushing it together with the code loses the comparison.
6. **Get the owner's authorization**, then tag and push the tag.
7. **Wait for CI and the release page.** `github-release.yml` publishes the
   changelog entry on GitHub. If it fails, the release still stands.
8. **Tidy up.** Close the advisory issues that the release resolves (the
   audit workflow opens issues but never closes them), move finished RFCs to
   `done/`, and update `ROADMAP.md`.

## What the release must leave true

Before step 6, check both. They are easy to forget because no script can:

- **Every page matches what the release changed**: requirements, design and
  behaviour. Compare each page with [Requirements](./requirements.md) and the
  decision records as well as with the code.
- **The security review is done.** If the release adds a flow of data or an
  outside service, or changes how someone signs in or what they may do,
  update the [security model](./security.md). Otherwise confirm that the
  existing protections still hold. See
  [Per release](./attack-surface-review-cadence.md#per-release).

## Tags

Tags are `X.Y.Z` **without `v`**, like the headings in the changelog. A tag
is never moved and a version is never used twice. If a release is bad, make a
new one.

## The changelog entry

- Heading: `## [X.Y.Z] - YYYY-MM-DD`, with the date of the **tag**.
- The first line starts with `**Minor` or `**Patch` in bold, so that a script
  can compare it with the changes.
- Then what changed for the reader, grouped as in
  [Keep a Changelog](https://keepachangelog.com/en/1.1.0/): Added, Changed,
  Deprecated, Removed, Fixed, Security. Say first what an operator or
  integrator **must do**.
- One line for the [security review](./attack-surface-review-cadence.md#per-release),
  also when the answer is "not relevant".
- Results of the checks in short. Long measurements and lessons belong in the
  RFC or the review.

`CHANGELOG.md` may not exceed 80 KB. When `scripts/drift-scan.sh` says it is
too large, move the oldest versions with `scripts/changelog-archive-split.sh`.

## Evidence

- A result is the saved output of a command, not a sentence about it.
- A number states the command and the commit it comes from.
- Compare the size of a build only with one measured the same way. The
  `sha256` and the plain size identify a file; the compressed size also
  depends on the compressor.
- When you test a request, save the status line, and also the body if two
  results have the same status.

## What is checked

`scripts/drift-scan.sh` checks that every tag has a changelog entry and the
other way round, that a patch adds no route or migration and does not raise
the Rust version, and that the changelog is not too large.

Ten old versions are exceptions, and none may be added. Tagged without an
entry: 0.1.0, 0.2.0, 0.3.1, 0.4.0, 0.50.2, 0.79.6. With an entry but no tag:
0.50.3, 0.64.0, 0.78.13, 0.79.7.

## Publishing to crates.io

**No cesauth crate is published.** The name
[`cesauth`](https://crates.io/crates/cesauth) is reserved with an empty
version 0.0.0. All seven crates have `publish = false`, so that nothing is
published by accident; a version on crates.io can never be deleted.

The other names are not reserved, on purpose. Reserving unused names is
discouraged there and gives no real protection.

`cesauth-core` may later be published under the name `cesauth`. The architect
plans when, and the owner authorizes it. These conditions apply:

| Condition | State |
|---|---|
| Someone outside this repository needs it | Not met; this one decides |
| Its public types no longer change freely between minor versions | Not met; the README and the changelog say that they do |
| The known defects in this crate are fixed ([Known limitations](../known-limitations.md)) | Not met |
| Its description makes clear that it is a library and not the server | To do when publishing |
| All uses of `cesauth_core` are renamed, as a change of its own | Mechanical, but large |

Two consequences to know in advance: the first version would be the current
one and not 0.0.1, and Cargo treats each `0.x` as a compatible series, so a
breaking change must then raise the minor version. Our own rule already does.

As long as the README says that public types may change, `publish = false`
stays. Change both together or neither.
