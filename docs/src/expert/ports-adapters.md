# Ports and adapters

A **port** is a trait in `core` that says what the rules need. An
**adapter** implements it: `adapter-cloudflare` for production,
`adapter-test` in memory for tests.

## Ports are named after what they do

There is no general "key-value store" trait. Each port offers only the
operations its callers need:

| Port | Main operations | Production |
|---|---|---|
| `AuthChallengeStore` | `put`, `peek`, `take`, `bump_magic_link_attempts` | Durable Object |
| `RefreshTokenFamilyStore` | `init`, `rotate`, `revoke`, `peek` | Durable Object |
| `ActiveSessionStore` | `start`, `touch`, `status`, `revoke`, `list_for_user` | Durable Object |
| `RateLimitStore` | `hit`, `reset` | Durable Object |
| `UserRepository`, `ClientRepository`, `AuthenticatorRepository`, `GrantRepository`, `SigningKeyRepository` | Read and write rows | D1 |
| `AuditEventRepository` | Append to and read the chain | D1 |
| `AuditChainCheckpointStore`, `CacheStore` | Read, write | KV |
| `MagicLinkMailer` | `send` | Mail service |

More ports are in the module they belong to: `tenancy/ports.rs`,
`authz/ports.rs`, `billing/ports.rs`, `admin/ports.rs`, `totp/storage.rs`,
`invitation.rs` and `deletion.rs`.

The benefit is that a rule such as "take this code, once" is visible in the
type. With a general store, someone would sooner or later read a code from
D1 and allow it to be used twice.

## Services

A service in `core/src/service/` combines ports into a flow. The ports
arrive as generic types, collected in a struct:

```rust,ignore
pub async fn exchange_code<CR, AS, FS, GR, UR, RL>(
    deps:   &TokenDeps<'_, CR, AS, FS, GR, UR, RL>,
    signer: &JwtSigner,
    cfg:    &TokenConfig<'_>,
    input:  &ExchangeCodeInput<'_>,
) -> CoreResult<TokenResponse>
```

The compiler inserts the adapter, so there is no cost while running, and
tests pass in-memory stores instead.

## The in-memory adapters define the behaviour

Their tests state what every adapter must do:

- `take` returns a challenge once, then nothing.
- `rotate` with an old refresh token answers `ReusedAndRevoked`, and from
  then on the family answers `AlreadyRevoked`.
- A hit after the rate-limit window starts a new count.
- Two users in one tenant cannot have the same address, whatever the case
  of its letters.

These tests **do not run against the Cloudflare adapters**. Only a few whole
flows do ([Testing](./architecture.md#testing)). If you change
one of those, compare it with its in-memory twin line by line and try it
with `wrangler dev`.

The types of the stored state, such as `Challenge`, `FamilyState` and
`SessionState`, are in `core::ports::store` and used by both.

## Errors

A port returns `PortResult<T>`. Its error, `PortError`, is one of:

| Error | Meaning |
|---|---|
| `NotFound` | No such record |
| `Conflict` | It already exists |
| `PreconditionFailed` | It exists, but is not in a state that allows this |
| `Unavailable` | The storage failed; trying again may help |
| `Serialization` | The stored data could not be read or written |

Services translate these into `CoreError`, and `backend` turns that into a
response. Ports know nothing about HTTP.

## Writing a D1 adapter

Two helpers in `adapter-cloudflare/src/ports/repo.rs` avoid common
mistakes:

- **`d1_int(v)`** for every `i64` in `.bind(&[…])`. A plain `i64.into()`
  becomes a JavaScript BigInt, which D1 refuses when the query runs.
- **`run_err("context", e)`** when a query fails. It logs the real error.
  `PortError::Unavailable` carries no details, so without this the cause is
  lost.
