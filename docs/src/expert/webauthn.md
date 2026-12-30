# Passkeys (WebAuthn)

cesauth implements a small part of WebAuthn itself, in pure Rust. The usual
library, `webauthn-rs`, depends on OpenSSL, which does not build for
Workers. The implementation has host tests, but no FIDO certification.

## What is supported

| Topic | Behaviour |
|---|---|
| Algorithms | Ed25519 (`-8`) and ES256 (`-7`). RSA is refused. |
| Attestation | `none` only. cesauth does not check which make of authenticator is used. |
| Credential type | Discoverable ("resident key required"). The user does not type a name to sign in. |
| User verification | Asked for as `preferred`, and **not enforced**. An authenticator without a PIN or biometric is accepted. |
| Autofill sign-in (conditional UI) | Not supported |
| Transports and backup flags | Not recorded. The columns exist but hold fixed values. |

A user who also has an authenticator app is not asked for a code after a
passkey sign-in. The reason is that the device is supposed to have checked a
PIN or fingerprint. **cesauth does not confirm that it did**, so with some
security keys, having the key is enough. See
[Known limitations](../known-limitations.md#signing-in).

A passkey belongs to one hostname, `WEBAUTHN_RP_ID`. If that changes, every
existing passkey stops working.

## Registering

The user must already be signed in. The account always comes from the
session, never from the request.

```text
POST /webauthn/register/start       session + Content-Type: application/json
  └─ store a random challenge (one use) and return the creation options

navigator.credentials.create()      in the browser

POST /webauthn/register/finish      Content-Type: application/json
  ├─ take the challenge
  ├─ check type, challenge and origin in clientDataJSON
  ├─ check attestation format, RP id hash, user-present flag, algorithm
  └─ store the public key
```

## Signing in

```text
POST /webauthn/authenticate/start
  └─ store a random challenge; return it with an empty allow list

navigator.credentials.get()         in the browser

POST /webauthn/authenticate/finish  Content-Type: application/json
  ├─ take the challenge
  ├─ find the passkey by credential id
  ├─ check type, challenge, origin, RP id hash and user-present flag
  ├─ check that the signature counter went up (or is always zero)
  ├─ verify the signature
  └─ start the session and redirect
```

A counter that does not go up can mean that the key was copied, so the
sign-in is refused.

The exact content type is a security control, not a formality. See
[CSRF](./csrf.md).

## Errors

A failed ceremony returns `error` and a `kind`, so that a page can explain
what to do:

| `kind` | Meaning |
|---|---|
| `unknown_credential` | This passkey is not registered here |
| `relying_party_mismatch` | It was made for another hostname |
| `other` | Anything else, including a bad signature or a stale request |

`signature_invalid`, `challenge_mismatch` and `user_cancelled` are also
defined, but no response carries them today. The exact cause is in the
audit row, kind `auth_failed`.

## Source

- `crates/core/src/webauthn/`: parsing and verification
- `crates/backend/src/routes/webauthn/`: the four routes
- `crates/adapter-test/src/repo/authenticators.rs`: the in-memory store used
  in tests
