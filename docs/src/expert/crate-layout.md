# Crate layout

cesauth is one Cargo workspace with seven crates in `crates/`:

| Crate | Contains | Runs on |
|---|---|---|
| `core` | Rules for OIDC, WebAuthn, TOTP, magic links, sessions, tenancy and audit; port traits; texts in both languages | Everywhere |
| `adapter-cloudflare` | Durable Object classes; ports implemented with D1, KV, Durable Objects and mail | Worker |
| `adapter-test` | Ports implemented in memory | Tests |
| `backend` | The Worker: routes, configuration, cookies, audit writing, daily tasks | Worker |
| `frontend` | The browser app (Leptos) and the HTML templates the Worker uses | Browser and Worker |
| `migrate` | `cesauth-migrate`, a command-line tool to [export and check data](../deployment/data-migration.md) | Your computer |
| `migrate-test` | Runs all files in `migrations/` against SQLite and checks the resulting schema | Tests |

Other directories:

| Path | Contains |
|---|---|
| `migrations/` | D1 schema |
| `docs/` | This book |
| `rfcs/` | Design documents: `proposed`, `accepted`, `done` and so on |
| `scripts/` | Checks that also run in CI |
| `e2e/` | Browser tests (Playwright) |
| `fuzz/`, `verification/` | Fuzz targets; the formal-verification pilot |
| `wrangler.toml` | Worker configuration |

## Rules

- **`core` has no dependency on Cloudflare**, on an async runtime, or on the
  other crates. This must find nothing:
  `grep -rn 'use worker' crates/core/src`.
- **`adapter-test` is a crate of its own**, so that no test code can end up
  in the Worker.
- **`frontend` depends only on `core`**, so pages can be changed without
  touching the server.

## Modules

A module with submodules is written as `foo.rs` next to a directory `foo/`,
not as `foo/mod.rs`. Some older modules still use `mod.rs`; do not add new
ones. Tests are in a separate file, `foo/tests.rs`; see
[Contributing](./contributing.md#test-file-organization).
