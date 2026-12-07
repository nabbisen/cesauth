# Developer Handoff — 0.111.0 slices 1 & 2, advisory bumps, the serial-backend pin, and RFC 8032 vectors

**Architect, 2026-12-08.** Target level **patch** (argued in
`.git-exclude/reviewed/0.111.0-scope.md` §5). Base: `b591083`, tree clean.

Two slices in one handoff, because they verify each other: the backend pin (§6.2)
changes which arithmetic the test suite runs, and the RFC 8032 vectors (§6.4) are
what make that change checkable as behaviour rather than as a cfg string.

---

## 1. Purpose

`Cargo deny` is red on `b591083` — seven scheduled runs. Close all four findings
in a way that is true rather than quiet, and close the verification gap that the
fourth finding exposed.

## 2. Why this matters

Finding 4 is an arithmetic bug in `curve25519-dalek`'s AVX-512 backend. This
product signs **every** token with EdDSA through that crate. The deployed Worker
does not compile the vulnerable code (§4.1) — but the host test suite does, and on
AVX-512-IFMA hardware it runs it. So the 1,794 tests that vouch for the signing
path have been exercising arithmetic that production never executes, and the
signer's tests are round-trip only, which cannot detect a uniform arithmetic
fault at all.

## 3. Resolved decisions — do not re-open

1. **`serde_json` and `pin-project-lite` are bumped, not analysed.** The fix is a
   patch bump; it is cheaper than studying reachability. Do not write a
   reachability argument for them.
2. **RUSTSEC-2026-0620 is *not* fixed in this cut.** The real fix is a nine-crate
   migration (§4.4) that needs an RFC and its own release. Do not attempt
   `ed25519-dalek` 3 here. Do not "try it and see if it compiles".
3. **The host backend is pinned to `serial`.** This is a mitigation with three
   independent justifications (scope §2e), not a workaround.
4. **The `audit.toml` ignore for 0620 is dated and justified by the pin**, with
   the RFC named as its retirement condition. An undated or unexplained ignore is
   a rejection.
5. **The gate reads the emitted cfg, not the config file** (§9).

## 4. Facts already measured — do not re-derive

**4.1 Production does not compile the vulnerable backend.** Read from this
repo's build-script outputs:
`target/wasm32-unknown-unknown/debug/build/curve25519-dalek-*/output` →
`curve25519_dalek_backend="serial"`, `bits="32"`. Host
(`target/debug/...`) → `backend="simd"`, `bits="64"`.
`build.rs`'s `is_capable_simd` requires `x86_64` **and** 64-bit pointers; the
AVX-512 choice is then made at runtime in `src/backend/mod.rs:58-69` via
`cpufeatures::new!(cpuid_avx512, "avx512ifma", "avx512vl")`.

**4.2 No existing override.** `RUSTFLAGS` and `target-cpu` appear in neither
`.cargo/config.toml` nor any workflow.

**4.3 The pin works.** Already verified: building `cesauth-core` with
`RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'` exits 0 and emits
`curve25519_dalek_backend="serial"` on the host. `build.rs:52-71` accepts
`serial` unconditionally; only a `simd` override on an incapable target panics.

**4.4 The real fix's blast radius**, resolved in a scratch crate — nine crates:
`ed25519-dalek` 2.2.0→3.0.0, `curve25519-dalek` 4.1.3→**5.1.0**, `ed25519`
2.2.3→3.0.0, `signature` 2.2.0→3.0.0, `pkcs8` 0.10.2→0.11.0, `der` 0.7.10→0.8.3,
`spki` 0.7.3→0.8.1, `sha2` 0.10.9→**0.11.3**, `digest` 0.10.7→**0.11.3**.
`sha2`/`digest` are workspace deps, so it reaches the ADR-010 hash chain, TOTP,
PKCE and WebAuthn. `ed25519-dalek` 3 also has **no `std` feature**.

**4.5 The update is clean.** `cargo update -p serde_json -p pin-project-lite
--dry-run` moves exactly those two (1.0.149→1.0.157, 0.2.17→0.2.19).
`cargo update -p curve25519-dalek --dry-run` locks **0 packages**.

**4.6 Ed25519 has no known-answer test.** `jwt/signer.rs` has eleven tests, all
round-trip. TOTP has RFC 6238 App. B
(`crates/core/src/totp/tests/rfc6238_vectors.rs`); PKCE has RFC 7636 App. B
(`crates/core/src/oidc/pkce/tests.rs:6`).

## 5. Report-and-stop gates

Stop and report rather than improvising if:

- the two-package `cargo update` moves any **third** package;
- pinning the backend breaks any test — that is a finding about the serial
  backend, or about a test that depended on simd, and it is **more** important
  than this slice;
- any RFC 8032 vector fails. Do not adjust the vector, the encoding, or the
  test. A failing published vector against our signer is a stop-everything
  result;
- the wasm32 build's emitted backend is anything but `serial`;
- `cargo deny` still reports a finding after the bumps and the ignore.

## 6. Change scope

**6.1 The bumps.** `cargo update -p serde_json -p pin-project-lite`. Lockfile
only; no manifest edit.

**6.2 The host backend pin.** In `.cargo/config.toml`, scope the flag to x86_64
rather than setting a global `RUSTFLAGS` — a bare `[build] rustflags` would apply
to the wasm32 target too and would fight CI's own flags:

```toml
[target.'cfg(target_arch = "x86_64")']
rustflags = ['--cfg', 'curve25519_dalek_backend="serial"']
```

Comment it with *why*: RUSTSEC-2026-0620, that production is wasm32/serial
already, and that this makes host tests run production's backend. **Verify by
reading the emitted cfg** (§4.1's artifact), not by trusting the file.

Note: this invalidates the build cache on first use. Expected, once.

**6.3 The ignore.** Add RUSTSEC-2026-0620 to `audit.toml` (or `deny.toml`,
whichever the gate reads) with the date, the pin as justification, the wasm32
witness, and the retirement condition: *"retires when the `ed25519-dalek` 2 → 3
RFC lands."*

**6.4 RFC 8032 §7.1 vectors.** New module beside the signer's tests, following
`crates/core/src/totp/tests/rfc6238_vectors.rs`'s shape as closely as the signer allows. Per
vector: the 32-byte secret key, the public key, the message, and the expected
64-byte signature, all as hex literals from the RFC. Assert **both** directions:

- signing the message with the secret key produces the expected signature
  **byte for byte**;
- the expected signature verifies against the public key;
- a single-bit flip in the signature fails verification.

Cite the RFC section in a module doc comment, as the TOTP and PKCE vector
modules do.

**6.5 The gate** — §9.

**6.6 The template rule.** Add to `rfcs/handoffs/TEMPLATE.md` §3 or §8: *a G1 key
submission must quote the doc comments on the keys adjacent to where the new key
would land.* Four lines. This is the remedy for a failure that has now happened
three times.

## 7. Explicit non-change scope

- **No `ed25519-dalek` 3.** Not in a branch, not "to measure", not behind a
  feature flag.
- **No change to `jwt/signer.rs`'s signing or verification code.** §6.4 adds
  tests. If a vector fails, that is §5, not an edit.
- **No new i18n keys**; no route added or removed (the surface stays at 197).
- **No reachability write-up** for findings 1–3.
- **No CHANGELOG or ROADMAP volume work** — that is the other handoff.
- **Do not remove** the `pkcs8 = "0.10"` direct dependency or its comment.

## 8. Task detail worth stating explicitly

**On the vectors' encoding.** RFC 8032 gives raw Ed25519 keys and signatures.
Our signer loads PKCS#8 PEM (`jwt/signer.rs:67`,
`ed25519_dalek::pkcs8::DecodePrivateKey`). Build the test signer from raw bytes
via `SigningKey::from_bytes` — which `jwt/signer.rs:381`'s `test_signer` and
`migrate/export.rs:41` already do — rather than constructing PKCS#8 wrappers
around the RFC's keys. The vectors test the *arithmetic*, not the key loader.

**On what the vectors are for.** They must fail if the scalar multiplication is
wrong. A test that signs and then verifies with the same library cannot do that.
If you find yourself comparing our signature to another of our signatures, the
test has lost its purpose.

**On the ignore's honesty.** The justification is that the vulnerable code is not
compiled — in production because the target is wasm32, in host builds because of
§6.2. Both halves are needed. Do not write "not reachable" without naming which
mechanism makes it so for which target.

## 9. Assert machine-checkable things mechanically

Add to `scripts/drift-scan.sh`: **the compiled curve25519 backend is `serial` on
both targets.** Read the build-script artifact, which is the fact itself:

```sh
# every curve25519-dalek build-script output in the tree must say serial
for f in $(find target -path '*/build/curve25519-dalek-*/output' 2>/dev/null); do
  grep -q 'curve25519_dalek_backend="serial"' "$f" || fail "$f is not serial"
done
```

Design notes, since the naive version is wrong in two ways: the loop must not
pass vacuously when `target/` is absent or clean (require at least one artifact,
or skip with a stated reason and a non-silent message), and it must report the
offending path rather than a bare boolean. Follow the script's existing `ℹ️`
reporting convention and print the count of artifacts checked, as the other
checks do.

## 10. Required tests and evidence

Canonical host command (`docs/src/expert/contributing.md:38-56`), five `-p` flags
plus `--features cesauth-frontend/csr`, **run with §6.2's pin in place** — that is
the point of the slice. Expect **12 `test result:` lines**; sum them
programmatically (awk/python over the full output), never by hand, and include
doc-tests.

Evidence into `.git-exclude/release/0.111.0/`:

1. host suite — full output, with the summed total stated;
2. `cargo clippy` — 0 errors;
3. `cargo deny` — **all four sections ok**, and the advisories section showing
   0620 as ignored rather than absent;
4. wasm32 build — clean;
5. `scripts/drift-scan.sh` — including the new backend line;
6. `scripts/route-contracts-check.sh` — 197 routes, seven coverage figures;
7. **the two build-script `output` files**, host and wasm32, both reading
   `serial` — this is slice 1's primary witness;
8. `cargo tree -p curve25519-dalek` or the lockfile lines, showing 4.1.3 is still
   what resolves (i.e. the pin is a backend choice, not a version change).

For each log, state in `provenance.log` which tree it came from.

## 11. What must NOT be claimed

- Not "RUSTSEC-2026-0620 is fixed". It is **mitigated and ignored, dated**. The
  vulnerable version is still in the lockfile.
- Not "the AVX-512 bug was unreachable". It was reachable in host builds and in
  `cesauth-migrate` on AVX-512-IFMA hardware, and §6.2 is what changes that.
- Not "the stack-overflow advisory was not exploitable". That was not tested and
  must not be asserted in either direction.
- Not "the signing path is now verified". The vectors verify the arithmetic
  against published values on the backend the tests compile. They say nothing
  about the AVX-512 backend, which we no longer build.
- Not "tests pass, so the serial backend is equivalent to simd". The vectors pin
  serial to the RFC. simd is untested by us and now unbuilt.

## 12. Prohibited shortcuts

- Do not globally set `[build] rustflags` — §6.2 explains why.
- Do not satisfy §9 by grepping `.cargo/config.toml`. A config line can be
  present and overridden; only the emitted cfg is the fact.
- Do not take vectors from a blog, a gist, or another crate's test suite. RFC
  8032 §7.1, transcribed, with the section cited.
- Do not add `#[ignore]` to anything, and do not weaken an assertion to make a
  vector pass.
- Do not run `cargo update` bare.

## 13. Acceptance criteria

1. `cargo deny` green in all four sections; 0620 ignored with date, justification
   and retirement condition.
2. `serde_json` 1.0.157 and `pin-project-lite` 0.2.19 in the lockfile; no third
   package moved.
3. Both build-script outputs read `curve25519_dalek_backend="serial"`.
4. RFC 8032 §7.1 vectors present, asserting exact signature bytes, verification,
   and bit-flip rejection; RFC section cited.
5. Host suite green with the pin in place, total summed programmatically.
6. drift-scan asserts the backend and reports what it checked.
7. 197 routes, 0 added, 0 removed.
8. `TEMPLATE.md` carries the adjacent-doc-comment rule.

## 14. Known risks

- **The pin invalidates the build cache.** One slow rebuild. Not a problem, but
  do not mistake it for one.
- **A vector might fail.** Unlikely, and if it does it is the most important
  result this cut produces. §5 applies: stop and report.
- **The serial backend is slower.** Host test wall-clock may rise. Record it if
  it is dramatic; do not optimise it away.
- **`cargo deny`'s ignore key may be `[advisories] ignore` with a different
  syntax than expected.** Read the existing file — 0.110.0 slice C added `chrono`
  there; follow that precedent exactly.

## 15. Review request

Report to the architect via a single entry-point path under
`.git-exclude/review-request/`. State: the summed host total and its delta
against 1,794; the two build-script outputs verbatim; the `cargo deny` advisories
section verbatim; the vector count and their source section; and one line each on
anything in §5 that triggered.

If a vector failed, lead with that and stop there.
