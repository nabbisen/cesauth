# Contributing to cesauth

Thank you for considering a contribution. cesauth has one maintainer, so
small and clear changes are the easiest to accept.

## Before you start

- [Known limitations](../docs/src/known-limitations.md) and
  [ROADMAP.md](../ROADMAP.md) show what is known and planned.
- **Open an issue first** for anything larger: a new dependency or crate, a
  new endpoint, a change to the database, to the traits in `core::ports`, or
  to the consoles.
- **Report weaknesses privately**, as described in [SECURITY.md](SECURITY.md).

Good first contributions are bug fixes with a test, more tests, and
corrections to the documentation.

## Making a change

[Contributing](../docs/src/expert/contributing.md) in the book explains the
setup and the rules for code. The most important points:

- Run the commands under
  [Running tests](../docs/src/expert/contributing.md#running-tests).
- **Do not run `cargo fmt` on the whole tree.** Parts of the code are aligned
  by hand on purpose.
- Rules belong in `cesauth-core`; storage and network access in the adapters.
- A change of behaviour needs a test and an update of the documentation.

## Sending it

The maintainer's own work goes straight to `main`. **Contributions from
others come as pull requests** from a fork. Please:

- describe what changes for users or operators, and why;
- keep one topic per pull request;
- leave the version number and `CHANGELOG.md` alone; the maintainer writes
  the entry.

Commit messages can be in English or Japanese. Code comments and
documentation are in English.

## Conduct and license

The [Code of Conduct](CODE_OF_CONDUCT.md) applies. Your contribution is
licensed under the [Apache License 2.0](../LICENSE), like the rest.
