# Architecture overview

```text
 browser, applications
          │
 ┌────────▼─────────┐        ┌───────────────────┐
 │     backend      │ serves │     frontend      │
 │ routes, cron, DO │ ─────► │ Leptos app (WASM) │
 │ exports (WASM)   │        │ + HTML templates  │
 └───┬──────────┬───┘        └─────────┬─────────┘
     │          │                      │
     │   ┌──────▼─────────────┐        │
     │   │ adapter-cloudflare │        │
     │   │ D1, KV, DO, mail   │        │
     │   └──────┬─────────────┘        │
     │          │ implements ports     │
 ┌───▼──────────▼──────────────────────▼──┐
 │                 core                   │
 │     rules, services, port traits       │
 └───────────────────▲────────────────────┘
                     │ implements ports
              ┌──────┴───────┐
              │ adapter-test │  in memory, for tests
              └──────────────┘
```

[Crate layout](./crate-layout.md) describes each part.

## Why it is split like this

cesauth runs on Cloudflare, but `core` must not depend on Cloudflare. It
holds the rules of OIDC, WebAuthn, sessions and so on, and describes what it
needs from storage as traits, called *ports*. This has two benefits:

- The rules can be tested in seconds on an ordinary computer.
- The type system shows which kind of storage is used. A database that may
  return slightly old data and an object that handles one request at a time
  are different ports, so they cannot be confused.

See [Ports and adapters](./ports-adapters.md).

## A request

A handler in `backend`:

1. reads and checks the request;
2. creates the adapters from the Worker's environment;
3. calls a function in `core`;
4. turns the result into a response and writes the audit event.

A decision that is about identity, tokens or permissions belongs in `core`.
Some older handlers still contain such decisions; move them when you change
those handlers.

## Two kinds of page

| Kind | Used for |
|---|---|
| HTML made by the server | Steps needed to sign in, so that they work without JavaScript |
| Leptos app in the browser | The security page and the consoles |

`/login` is still of the second kind. The rule and its exceptions are in the
[View rendering policy](./view-rendering-policy.md).

The browser app is built by Trunk into `crates/frontend/dist` and served as
static assets. The Worker sends a small HTML shell that loads it, and the
app fetches its data from `.json` routes. That is why
`make build-frontend` must run before `wrangler deploy`.

## Building

| Target | Crates | Command |
|---|---|---|
| Your computer | All, for tests | `cargo test --workspace` |
| `wasm32-unknown-unknown` | `backend` and what it uses | `worker-build --release crates/backend`, run by wrangler |
| `wasm32-unknown-unknown` | `frontend` | `make build-frontend` |

The Rust version is fixed in `rust-toolchain.toml`, and the version of
`worker-build` in `wrangler.toml`. The repository root is a workspace
without a package of its own, so `worker-build` is always given
`crates/backend`.

## Testing

- **Unit tests in `core`** check single rules.
- **Tests with `adapter-test`** check whole flows, for example that a code
  can be used only once or that reusing a refresh token ends its family.
- **Fuzzing and property tests** cover parsers and `redirect_uri` matching.

- **Sign-ins against a real Worker** and a local D1, in
  `credentialed-flows.yml`: a first sign-in through an application, admin
  tokens, roles, account deletion and the session index.

The last kind is the only one that reaches the **Cloudflare adapters**, and it
covers only those flows. Other differences between them and the in-memory
adapters are found only by running `wrangler dev`. When you change an adapter, try the flow by hand; see
[First OIDC flow](../beginner/first-oidc-flow.md).
