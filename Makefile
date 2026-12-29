# cesauth — build orchestration
#
# Two WASM targets are compiled separately:
#
#   crates/frontend  → Trunk (+ a manual wasm-opt pass, see below)
#                       → dist/*.{js,wasm}  (browser, CSR)
#   crates/backend   → worker-build → build/     (Cloudflare Workers)
#
# Workers Static Assets serves the dist/ contents at /assets/*.
# The backend Worker handles all other routes.
#
# The Rust toolchain is pinned in `rust-toolchain.toml` (RFC 130 M2) —
# rustup picks it up automatically for every command in this repo.
#
# Prerequisites:
#   rustup target add wasm32-unknown-unknown
#   cargo install trunk
#   npm ci                    (at the repository root: the pinned wrangler,
#                              run as node_modules/.bin/wrangler -- never a
#                              global or npx, which bypass the pin; RFC 138)
#   curl, tar                 (fetches wasm-opt; see wasm-opt-fetch below)
#
# Usage:
#   make build       — full production build (frontend then backend)
#   make dev         — concurrent Trunk watch + wrangler dev
#   make test        — run host-side tests (cargo test, no WASM target)
#   make clean       — remove all build artefacts

.PHONY: build build-frontend build-backend dev dev-frontend dev-backend \
        test clean wasm-opt-fetch wrangler-installed

# RFC 138 C1-138: the wrangler pinned by the root package.json's lockfile. A
# forgotten `npm ci` stops with a message instead of running another version.
WRANGLER := node_modules/.bin/wrangler

wrangler-installed:
	@test -x $(WRANGLER) || { echo "wrangler is not installed: run \`npm ci\` at the repository root (RFC 138)" >&2; exit 1; }

# ── Build ────────────────────────────────────────────────────────────────────

## Full production build: frontend first, then backend.
## The backend wrangler.toml [assets] section reads crates/frontend/dist/,
## so the frontend must be built first.
build: build-frontend build-backend

# RFC 130 S1 (M1 measured: even Binaryen 132, the newest release as of
# writing, still rejects the module — the target-feature auto-detection
# RFC 130 §M1 hoped for does not happen in practice). Trunk's own
# `data-wasm-opt` release-mode optimize step fails wasm-validation: rustc's
# wasm32-unknown-unknown target now emits bulk-memory instructions by
# default (`rustc --print cfg --target wasm32-unknown-unknown`), and Trunk
# has no attribute to pass wasm-opt the `--enable-bulk-memory` flags that
# accepting them requires.
#
# `index.html` sets `data-wasm-opt="0"`, so Trunk skips its own (broken)
# optimize step and just stages the wasm-bindgen output. This target then
# runs the real wasm-opt — fetched directly from the upstream Binaryen
# release, not through Trunk's cache, so this works on a clean checkout
# without depending on Trunk ever having been asked to optimize anything —
# with the flags Trunk cannot pass, over whatever file Trunk staged.
#
# Pinned to version_123: the version this was verified against (RFC 130 §2).
# Re-verify before bumping; M1 already showed version_132 does not remove
# the need for this step.
#
# RFC 130 C1-130: this downloads and executes an 18 MB binary that then
# transforms the shipped wasm artifact — on every clean checkout and every
# CI run. deny.toml sets unknown-registry = "deny" and allow-git = [] for
# exactly this class of risk; an unpinned binary fetch would be a bigger
# unverified surface than anything that policy already governs. The
# SHA-256 below is fetched from Binaryen's own published .sha256 release
# asset (not computed from a file we already trusted) and checked after
# download; a mismatch aborts the build rather than running an unverified
# binary. Updating BINARYEN_VERSION without ALSO updating BINARYEN_SHA256
# to the new release's checksum silently drops this check — the verify
# step below fails loudly on a stale hash, but nothing stops someone
# copy-pasting the old hash next to a new version string, so treat "bump
# the version" and "bump the hash" as one edit, never two commits.
BINARYEN_VERSION := version_123
BINARYEN_DIR     := target/binaryen-$(BINARYEN_VERSION)
BINARYEN_OS      := $(shell uname -s)
BINARYEN_ARCH    := $(shell uname -m)
ifeq ($(BINARYEN_OS),Linux)
  BINARYEN_ARCH := $(if $(filter aarch64,$(BINARYEN_ARCH)),aarch64,x86_64)
  BINARYEN_ASSET := binaryen-$(BINARYEN_VERSION)-$(BINARYEN_ARCH)-linux.tar.gz
  ifeq ($(BINARYEN_ARCH),aarch64)
    BINARYEN_SHA256 := 4b6bd61ba6cd3b18c993b4657d93426c782f9b91b74be0d38018cd8be1319376
  else
    BINARYEN_SHA256 := e959f2170af4c20c552e9de3a0253704d6a9d2766e8fdb88e4d6ac4bae9388fe
  endif
else ifeq ($(BINARYEN_OS),Darwin)
  BINARYEN_ARCH := $(if $(filter arm64,$(BINARYEN_ARCH)),arm64,x86_64)
  BINARYEN_ASSET := binaryen-$(BINARYEN_VERSION)-$(BINARYEN_ARCH)-macos.tar.gz
  ifeq ($(BINARYEN_ARCH),arm64)
    BINARYEN_SHA256 := 74428be348c1a09863e7b642a1fa948cabf8ec9561052233d8288e941951725b
  else
    BINARYEN_SHA256 := cc18b14d2b673d9c66bf54f31ff2b0ceb23ba5132455b893965ae2792f9e00dd
  endif
else
  $(error RFC 130 S1: no Binaryen release mapping for OS "$(BINARYEN_OS)" — add one or fetch wasm-opt manually)
endif
BINARYEN_URL := https://github.com/WebAssembly/binaryen/releases/download/$(BINARYEN_VERSION)/$(BINARYEN_ASSET)

## Fetch wasm-opt directly from the upstream Binaryen release, cached
## under target/ so `make clean` removes it. No-op if already present.
## Verifies the download's SHA-256 against BINARYEN_SHA256 before
## extracting; aborts on mismatch rather than running an unverified binary
## (RFC 130 C1-130).
wasm-opt-fetch:
	@if [ ! -x "$(BINARYEN_DIR)/bin/wasm-opt" ]; then \
		echo "Fetching Binaryen $(BINARYEN_VERSION) ($(BINARYEN_ASSET))..."; \
		mkdir -p target; \
		curl -sSL -o target/$(BINARYEN_ASSET) "$(BINARYEN_URL)"; \
		echo "$(BINARYEN_SHA256)  target/$(BINARYEN_ASSET)" | sha256sum -c - || \
			{ echo "RFC 130 C1-130: checksum mismatch for $(BINARYEN_ASSET) — refusing to extract an unverified binary. Either the download was corrupted/tampered, or BINARYEN_SHA256 in the Makefile is stale for BINARYEN_VERSION." >&2; \
			  rm -f target/$(BINARYEN_ASSET); \
			  exit 1; }; \
		tar xzf target/$(BINARYEN_ASSET) -C target; \
		rm -f target/$(BINARYEN_ASSET); \
	fi

## Compile the Leptos CSR bundle with Trunk + copy static assets to
## dist/assets/. Output: crates/frontend/dist/assets/
##
## Trunk's own optimize step is disabled (see wasm-opt-fetch above); the
## wasm-opt invocation below applies the flags Trunk cannot pass. Runs
## against whatever `_bg.wasm` Trunk staged, name-agnostically (glob, not
## a fixed name) as a second line of defence even though --filehash false
## (RFC 130 S2) makes the name deterministic — a `data-filehash` *HTML*
## attribute does not exist on Trunk's `rust` asset (tested: silently
## ignored, hash still applied); `--filehash false` must be a CLI flag.
##
## --filehash false: deterministic `cesauth-frontend.js` /
## `cesauth-frontend_bg.wasm`, matching crates/backend/src/routes/
## leptos_shell.rs's LEPTOS_JS / LEPTOS_WASM constants (RFC 130 S2).
##
## RFC 134 C1-134: built files land under dist/assets/, not dist/ itself.
## leptos_shell.rs has always requested them at `/assets/...` — its own
## module doc said so — but `[assets] directory = "crates/frontend/dist"`
## in wrangler.toml serves flat from the root, so every asset 404'd and
## Leptos never mounted. Nesting under assets/ makes the shell's existing
## paths true instead of stripping the prefix from the shell: a flat
## dist/ means *any* built filename can shadow an application route at
## that path (exactly how dist/index.html swallowed `/` in C2-131);
## bounding built output to /assets/* closes that whole class, not just
## the one instance already found.
build-frontend: wasm-opt-fetch
	# RFC 133 F1b: start from nothing, so the output cannot depend on what
	# dist/ held before, and a failed Trunk leaves NO artifact rather than a
	# stale one. Same idiom as `clean`. (wasm-opt-fetch's download lives in
	# target/, so this does not force a re-download.)
	rm -rf crates/frontend/dist
	cd crates/frontend && trunk build --release --filehash false
	# RFC 133 F1a + T3 + C1-133. `wasm-opt -Oz` is not idempotent (753,095 ->
	# 752,485 -> 752,414 over three passes), so it must never read and write
	# one path. Its output goes to crates/frontend/.wasm-opt-tmp/, OUTSIDE
	# dist/, and replaces the input only if wasm-opt SUCCEEDED. dist/ is the
	# deployed asset directory (wrangler.toml [assets]), so no partially
	# written file may ever exist inside it, and none does: an interruption or a
	# failure leaves the unoptimized-but-valid wasm in dist/ and a partial file
	# only in the temp directory. The final `mv` is one rename(2) (both paths
	# are on one filesystem, and rename is atomic across directories there), so
	# the shipped file is never partial either. The existence check makes an
	# empty glob loud: with dist/ cleared, a Trunk that emits no wasm would
	# otherwise hand wasm-opt a file literally named `*_bg.wasm`. Each iteration
	# fails the target itself, because a `for` loop reports only its last
	# iteration's status.
	set -e; \
	tmpdir=crates/frontend/.wasm-opt-tmp; \
	for f in crates/frontend/dist/*_bg.wasm; do \
		if [ ! -f "$$f" ]; then \
			echo "build-frontend: trunk emitted no crates/frontend/dist/*_bg.wasm, so there is nothing to optimize (trunk exited 0 without producing the wasm; check crates/frontend/index.html and the trunk output above)" >&2; \
			exit 1; \
		fi; \
		mkdir -p "$$tmpdir"; \
		out="$$tmpdir/$$(basename "$$f")"; \
		if ! "$(CURDIR)/$(BINARYEN_DIR)/bin/wasm-opt" \
				--enable-bulk-memory --enable-bulk-memory-opt -Oz \
				-o "$$out" "$$f"; then \
			echo "build-frontend: wasm-opt failed on $$f; the unoptimized wasm was left in place" >&2; \
			rm -f "$$out"; \
			rmdir "$$tmpdir" 2>/dev/null; \
			exit 1; \
		fi; \
		mv "$$out" "$$f"; \
	done; \
	rmdir "$$tmpdir"
	# RFC 131 C2-131: Trunk always emits dist/index.html — its own dev
	# template, whose module doc already said it is "NOT served directly"
	# in production. It was: Cloudflare Workers Static Assets serves a
	# matching static file before the Worker script runs at all, so `/`
	# was resolving to this file instead of routes::ui::login, with none
	# of the Worker's security headers (no CSP, nothing) applied. Removing
	# it makes the Worker's leptos_shell.rs shell the only shell — which
	# is what both implementations already claimed — and turns "no .html
	# in the deployed asset directory" into an assertable invariant
	# (route-contracts-check.sh). `trunk serve` is unaffected: it reads
	# the source template at crates/frontend/index.html directly, which
	# this does not touch. Removed before the assets/ move below so it
	# never has a chance to land there either.
	rm -f crates/frontend/dist/index.html
	mkdir -p crates/frontend/dist/assets
	mv crates/frontend/dist/*.js crates/frontend/dist/*_bg.wasm crates/frontend/dist/assets/
	cp crates/frontend/static/* crates/frontend/dist/assets/

## Compile the Cloudflare Workers backend.
## Output: crates/backend/build/worker/shim.mjs + *.wasm
build-backend: wrangler-installed
	$(WRANGLER) build

# ── Development ──────────────────────────────────────────────────────────────

## Run both the Leptos frontend and the wrangler dev server concurrently.
## The frontend watcher rebuilds the WASM bundle on file changes.
## The backend dev server hot-reloads on its own file changes.
##
## Ports:
##   http://localhost:8787  — wrangler dev (full app with backend routes)
##   http://localhost:8080  — trunk serve  (frontend-only, no backend routes)
##
## Typical workflow: open localhost:8787 for full-stack testing.
## Use localhost:8080 only when iterating on frontend component layout
## without needing backend calls.
dev: build-frontend
	$(MAKE) -j2 dev-frontend dev-backend

dev-frontend:
	cd crates/frontend && trunk watch

dev-backend: wrangler-installed
	$(WRANGLER) dev

# ── Tests ────────────────────────────────────────────────────────────────────

## Run all host-side tests (no WASM target required).
## CI runs more than this: see docs/src/expert/contributing.md, Running tests.
test:
	cargo test -p cesauth-core \
	           -p cesauth-frontend \
	           -p cesauth-adapter-test \
	           -p cesauth-migrate-test \
	           --tests --lib

# ── Utilities ────────────────────────────────────────────────────────────────

## Remove build artefacts from both Trunk and wrangler.
clean:
	rm -rf crates/frontend/dist
	rm -rf crates/backend/build
	rm -rf .wrangler/state
	rm -rf target/binaryen-*
	cargo clean -p cesauth-backend -p cesauth-frontend
