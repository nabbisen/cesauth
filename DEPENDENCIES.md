# Dependencies

Which tools and dependencies are pinned or held back, why, and when to look
again. Last reviewed: 2026-12-29 (0.111.0).

---

## Mockup import source (RFC 131 R2a)

`crates/frontend/src/view_models/`, `icons/` and `components/primitives/`
came from a separate mockup repository, at tag `v0.14.0`, commit
`df3d9d0e62b101736a53c09da50093d104312d11`. That repository is frozen. The
copies here are the originals now; change them here.

---

## Pinned build and test tooling

Tools that CI installs rather than resolving through `Cargo.lock`. Each has
been unpinned at some point and each has cost a release, so the version lives
here and the install sites reference this section.

| Tool | Pin | Install sites | Why |
|---|---|---|---|
| `trunk` | **0.21.14** | `trunk-release-build.yml`, `worker-build.yml` (both jobs), `browser-tests.yml`, `bundle-size.yml`, `credentialed-flows.yml` in `.github/workflows/` | RFC 131 C1-R5 |
| `worker-build` | `0.8.4` | `wrangler.toml` | RFC 131 C1-131 |
| `worker` (crate) | `=0.8.3` | `Cargo.toml` | RFC 134 |
| `@playwright/test` | `1.63.0` | `e2e/package.json` + committed `package-lock.json` | RFC 131 R5 §9 |
| `axe-playwright` | `2.2.2` | `e2e/package.json` + committed `package-lock.json` | RFC 131 R5 §9 |
| `mdbook` | **0.5.4** | `.github/workflows/docs.yml` | RFC 138 D1 |
| `wrangler` | **4.131.2** | root `package.json` + committed `package-lock.json`; `wranglerVersion` in `bundle-size.yml` | RFC 138 D2 |
| Binaryen (`wasm-opt`) | **version_123** | `Makefile` (`BINARYEN_VERSION`) | RFC 130 |
| `twiggy` | **0.8.0** | `.github/workflows/bundle-size.yml` (`cargo install twiggy --version 0.8.0 --locked`) | 0.109.0-release-machinery handoff T5. **0.7.0 (the then-latest at install time) panics** ("should not parse the same key into multiple items") on this project's wasm, built with `--enable-bulk-memory`; 0.8.0 does not. Pinned past that finding, not picked arbitrarily. |

**wrangler, 4.131.2 (RFC 138 D2, 2026-09-15).** wrangler is the deploy tool,
and the one that governs the Workers Static Assets defaults behind RFC 131
C1-131's `/`-shadowing finding. It was unpinned at four sites — three
`npx wrangler` calls and `bundle-size.yml`'s `wrangler-action` — and moved
4.131.1 → 4.131.2 between 2026-09-12 and 2026-09-15 with no commit to this
repository. 4.131.2 was **measured from a root `npm install`**, not from a
global: on the machine it was measured on, a bare `wrangler` resolved a bun
global at 4.97.0, while `npx wrangler` resolved the npx cache at 4.131.2.

**A lockfile pins nothing unless something installs from it, and nothing calls
around it.** Every invocation — CI jobs, `Makefile` targets, scripts — runs
`node_modules/.bin/wrangler`, which exists only after a root `npm ci` and fails
with a message saying so when it is missing (RFC 138 C1-138). `npx wrangler` is
not used: without the install it silently runs the npx cache's copy, or fetches
the latest release. `wrangler-action`, which installs its own wrangler, is given
`wranglerVersion` explicitly. **Bumping wrangler:** change root `package.json`, regenerate the
lock with `npm install --package-lock-only`, update `wranglerVersion` in
`bundle-size.yml` and the table above, and re-run `wrangler build`, the runtime
smoke check and the browser suite — all three run through wrangler.

**mdbook, 0.5.4 (RFC 138 D1, 2026-09-15).** The version measured locally
(`mdbook --version`). `docs/book.toml` declares no preprocessors, so mdbook is
the whole install. Bump `docs.yml` and the table together.

**Trunk, 0.21.14 (RFC 131 C1-R5, 2026-09-12).** Previously
`cargo install trunk --locked` at every site, which is not a pin:
`--locked` honours *Trunk's own* lockfile, not a version this repository
chose, so each CI run installed whatever the latest release happened to be.
Two measured precedents make that unacceptable here — **RFC 130 finding 4a**
was caused by a Trunk/`wasm-opt` version difference, and **RFC 131 C1-131**
was `worker-build` floating to 0.8.5, raising a wasm-bindgen floor and
breaking the deploy path with no commit to this repository at all.

0.21.14 was measured locally on 2026-09-12 (`trunk --version`) and was also
crates.io's `max_stable_version` that day, so the pin changed nothing on the
day it landed. It freezes out the next release: 0.22.0 was in beta, and an
unpinned install would have taken it the moment it went stable.

**Bumping Trunk:** change all six `cargo install trunk --version` lines
together (`grep -rn 'install trunk' .github`), and the two in
`README.md` and `docs/src/beginner/prerequisites.md`, update the table above,
and re-run `make build-frontend` plus the `trunk-release-build` filename
assertion before merging — 4a was a version difference that only showed up in
emitted output.

---

## Accepted advisories

The full reasoning for each is in `.cargo/audit.toml`.

| Advisory | Crate | Kind | Why accepted | Look again when |
|---|---|---|---|---|
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5 | **Vulnerability** (timing) | Only secret inputs are at risk. cesauth uses it only to check passkey signatures, with public keys. | cesauth ever signs with P-256, or `p256` is upgraded |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 | **Vulnerability** (wrong result with AVX-512) | Mitigated: the affected code is not in the production build, and all builds are set to the `serial` backend. | `ed25519-dalek` 3 is adopted, which is the real fix |
| RUSTSEC-2026-0543 | `chrono` | Unmaintained | Comes only through `worker` | `worker` drops it |
| RUSTSEC-2024-0436 | `paste` 1.0.15 | Unmaintained | Used by Leptos while compiling; not in the product | Leptos 0.9 |
| RUSTSEC-2026-0173 | `proc-macro-error2` 2.0.1 | Unmaintained | The same | Leptos 0.9 |

`deny.toml` lists the first two as well.

**Fixed rather than accepted:** RUSTSEC-2026-0190 (`anyhow` → 1.0.104, RFC 125
T8) and RUSTSEC-2026-0221 (`event-listener` → 5.4.2). The latter arrived via
the same Leptos subtree but had a published patched version, so it needed no
ignore entry — check for one before accepting any future advisory.

---

## Held dependencies

### Leptos

`leptos` is pinned to `=0.8.19` and `leptos_router` to `=0.8.13`. CI builds
the browser app with them and tests it in a browser on every push. The next
series is 0.9; wait for a stable release.

---

### RustCrypto suite, held by `ed25519-dalek` 2

`ed25519-dalek` 2.2.0 signs and checks the JWTs. It requires the older
series of `sha2`, `sha1`, `hmac`, `pkcs8`, `rand_core` and
`crypto-common`, so all of them move together with version 3.

That upgrade is also the real fix for RUSTSEC-2026-0620. It touches the audit
hash chain, TOTP, PKCE and passkeys, so it gets its own RFC and release.
The signing code is in `crates/core/src/jwt/signer.rs`.

---

### `gloo-net` 0.6 → 0.7

**Current:** 0.6.0  **Latest:** 0.7.0

`gloo-net` is the browser HTTP client used by Leptos components
(`crates/frontend/src/pages/`).  Upgrade together with the next Leptos
version bump to avoid mixing gloo-net and leptos minor versions.

---

## How to re-audit

```sh
cargo update --dry-run --verbose 2>&1 | grep -E "Unchanged|Updating"
```

This shows both what would change (Updating) and what is held back
(Unchanged) and why.
