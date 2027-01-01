# Contributing

How to change cesauth: set up, test, and get a change into `main`. For
making a release, see [Releasing](./releasing.md). If you are not part of the
team, start with
[CONTRIBUTING.md](https://github.com/nabbisen/cesauth/blob/main/.github/CONTRIBUTING.md).

## Set up

| Tool | How |
|---|---|
| Rust | `rustup` installs the version in `rust-toolchain.toml` by itself. Use plain `cargo`, not a system package. |
| wrangler | `npm ci` in the repository root, then `node_modules/.bin/wrangler`. Do not use `npx wrangler` or a global copy: they can be another version without telling you. |
| worker-build | Nothing to do; the build command in `wrangler.toml` installs it. |
| Trunk, for the frontend | See [Prerequisites](../beginner/prerequisites.md) |
| mdBook, for these pages | `cargo install mdbook --version 0.5.4 --locked` |

## Running tests

```sh
# Unit, integration and documentation tests
cargo test -p cesauth-core -p cesauth-adapter-test -p cesauth-frontend \
           -p cesauth-backend -p cesauth-adapter-cloudflare \
           --features cesauth-frontend/csr

# The migrations, applied one after the other
cargo test -p cesauth-migrate-test --test migration_chain

# The Worker compiles
cargo check -p cesauth-backend --target wasm32-unknown-unknown

# Correctness lints block; style lints are advice
cargo clippy -p cesauth-core -p cesauth-adapter-test -p cesauth-migrate-test \
             -p cesauth-frontend -p cesauth-backend -p cesauth-adapter-cloudflare \
             --all-targets -- -D clippy::correctness

cargo deny check
bash scripts/drift-scan.sh
bash scripts/route-contracts-check.sh
mdbook build docs
```

- **Do not leave out `--features cesauth-frontend/csr`.** Without it, the
  browser app and its tests are not compiled.
- **Do not add `--lib`.** It skips the integration and documentation tests.
- To compare the number of tests, use exactly these commands and add up the
  `test result:` lines with a script. The changelog states the number for
  each release.

### CI gate parity

CI runs the same checks on every push to `main`, and some more: the browser
tests in `e2e/`, the size of the Worker, a start of the built Worker, and one
sign-in with a real database. `.github/release-gate-manifest.json` lists the
workflows that must start on such a push, and one of them checks that list.

| Workflow | When it runs |
|---|---|
| Those under `release` in the manifest | Every push to `main` |
| `github-release.yml` | A version tag; it publishes the release page |
| `fuzz.yml` | Weekly, and for pull requests that change the JWT parser. `clippy.yml` checks on every push that its target compiles. |

**CI reports; it does not block.** GitHub can only require checks for pull
requests, and this project commits to `main` directly. So check what you
changed before you push, and watch CI until it has finished. If it fails,
repairing it comes before any other work.

`unused_imports` and `unused_variables` are errors in `cesauth-backend`,
through an attribute in its `lib.rs`.

### Using the local machine

CI makes the full run. Locally, run what your change touches, so that the
machine stays usable for others:

| Run locally | Leave to CI |
|---|---|
| Tests and clippy for the changed crates | The whole list above |
| `drift-scan.sh` and `route-contracts-check.sh` | |
| A new test without its fix, to see it fail | |
| What CI cannot do, such as large downloads or comparisons | |

For heavy runs (builds, the browser tests, whole test suites):

- Use the lowest priority and at most half of the cores: `nice -n 19`, with
  `CARGO_BUILD_JOBS` and `RUST_TEST_THREADS` set.
- Do one at a time. If the load average is above half of the cores, wait.
- Pause at 85 °C until the processor is below 70 °C.
- Do not build in `/tmp`, which is often in memory. Use a folder that git
  ignores, set `CARGO_TARGET_DIR` to it, and remove it afterwards.

### Pinned tools

A check is only repeatable if its tool has a fixed version:

- Actions that only move files or set things up use a major version.
- Actions that decide a result use an exact version.
- Tools installed by command use `--version X --locked`. `--locked` alone
  still installs the newest version.
- npm tools come from the lockfile and are called from `node_modules/.bin/`.

The versions are listed in `DEPENDENCIES.md`.

## Writing code

- **Formatting.** Do not run `cargo fmt` on the whole tree. Some signatures
  are aligned by hand; see [Code style](./code-style.md).
- **Language.** Code comments and documentation are in English.
- **Decisions in `core`, effects outside.** See
  [Architecture](./architecture.md).

### Test file organization

Tests are not in the same file as the code:

- `src/some_mod.rs` has its tests in `src/some_mod/tests.rs`.
- When that grows too large, split it into `src/some_mod/tests/`.
- The same applies to files in `tests/`.

New modules use `foo.rs` next to `foo/`, not `foo/mod.rs`.

### Tests for dates

A test for date or time code must either go through the whole range, or cover
all four years of a leap-year cycle. Several tests that use the same date
count as one. Until 0.108.0 a date function was wrong for 45% of all days,
while every test passed because they all used 2024-01-01.

### Where a test comes from

Write a test from the requirement, the decision record or the RFC, not from
the code. The scope rule for roles had passing tests, and they confirmed
the mistake.

### Tests for permissions

Show both that the wrong person is refused and that the right one still gets
in. A refusal alone would also be the result if nobody could get in.

## Design first

**Important design decisions are not made while implementing.** Except for
urgent small fixes, work goes in this order:

| Step | Where it is written |
|---|---|
| 1. Goals and limits | `ROADMAP.md`, [decision records](./adr/) |
| 2. Requirements | [Requirements](./requirements.md), then the RFC |
| 3. Outer design and architecture | Decision records, [Architecture](./architecture.md) |
| 4. Inner design | The RFC's proposed design, then the handoff in `rfcs/handoffs/` |
| 5. Implementation | Follows the handoff |
| 6. Tests | The checks above, and what the handoff asks for |
| 7. Review | The changelog, and for security the [review file](./attack-surface-review-cadence.md#the-review-file) |
| 8. Release | [Releasing](./releasing.md); the owner authorizes |

If a decision comes up during step 5, stop and write it down first. The login
page once lost its ability to work without JavaScript because nobody had
decided that it should.

## RFC lifecycle

The rules are in RFC 000 (`rfcs/done/000-rfc-lifecycle-policy.md`). In short,
the folder shows the state:

| Folder | Meaning |
|---|---|
| `rfcs/proposed/` | Under discussion. **Do not implement yet.** |
| `rfcs/accepted/` | Approved by the owner. Work may start or has started. |
| `rfcs/done/` | Shipped, or merged |
| `rfcs/archive/` | Withdrawn or replaced |

Move the file, change its `Status` line, update `rfcs/README.md` and fix the
links in **one commit**. A new RFC takes the next number after the highest in
any folder. Numbers are never reused. Handoffs are in `rfcs/handoffs/`, based
on `TEMPLATE.md` there.

## How a change reaches `main`

**Commit to `main` and push.** There is normally no branch and no pull
request inside the team, because work is not done in parallel. Use a branch
when it has a reason of its own: something that must not reach `main` until
it is proven, or work that really does run at the same time. Contributions
from outside come as pull requests.

GitHub enforces three rules: `main` cannot be deleted or rewritten, its
history is linear, and tags cannot be moved or deleted.

## Adding a new route

1. Register it in `crates/backend/src/lib.rs`.
2. Add a row to [Route contracts](./route-contracts.md).
3. If it shows a page, follow the
   [Interface principles](./interface-principles.md) and the
   [View rendering policy](./view-rendering-policy.md).
4. If it changes something, protect it as described in
   [CSRF protection](./csrf.md).
5. Run `bash scripts/route-contracts-check.sh`.

The script fails if a route has no row, if a handler is not registered, if a
page that must work without JavaScript does not, or if a row says a CSRF
token is required and the handler does not check one.

To find out which handler serves a path, look at the registration in
`lib.rs`, not at file names. Some `/admin/t/…` handlers are outside the
admin folder.

## Documentation self-containment

**Everything a reader needs to know is in files that git tracks.** The
folder `.git-exclude/` holds the team's working papers and is not published.

- A definition, rule or decision that a tracked file depends on must be in a
  tracked file.
- A tracked file may name a private paper as the *source* of something, if it
  also states the substance itself.
- What cesauth **must** do is in [Requirements](./requirements.md) and the
  decision records. They replace the private requirements, which described
  version 0.78.13.

The [Private document manifest](./private-document-manifest.md) lists those
papers and where their content is. `scripts/drift-scan.sh` checks that the
manifest is complete, that [ADR-020](./adr/020-security-assurance-posture.md)
still contains the definitions the RFCs use, and that no tracked file refers
to the private `specs/` or `roles/` by path.

When you write documentation:

- Know for whom you write. **New users** need what cesauth is, a first run
  and answers to common problems. **Integrators and operators** need
  references and procedures. **Contributors** need goals, design and how to
  test. `SUMMARY.md` is ordered in this way; a page serves one of the three.
- Keep `README.md` short: what it is, why, how to start, where to read on.
- Write in English, also in code comments.
- Describe what the code does today, not when it was added. History belongs
  in the changelog.
- **Compare it with [Requirements](./requirements.md) first.** The code can be
  wrong. If the two differ, do not write the behaviour down as if it were
  intended: record a defect, or the decision that changed the requirement.
- Say each thing in one place, and link to it.
- If something does not work, say so in
  [Known limitations](../known-limitations.md).
