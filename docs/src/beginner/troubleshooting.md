# Troubleshooting a local run

Errors on a server are in the [Runbook](../deployment/runbook.md). What each
error code means is in [Error codes](../appendix/error-codes.md). Logs appear
in the terminal of `wrangler dev`.

## `wrangler: command not found`

Set `PATH` in this terminal, as in
[Prerequisites](./prerequisites.md#get-the-code).

## `wrangler dev` fails to start

| Message mentions | Do |
|---|---|
| `crates/frontend/dist` | `make build-frontend` |
| `trunk: not found` | [Install Trunk](./prerequisites.md#get-the-code) |
| `wasm32-unknown-unknown` | `rustup target add wasm32-unknown-unknown` |
| `D1_ERROR: no such table`, once running | [Apply the migrations](./first-local-run.md#step-1-create-the-database) with `--local` |

## `/login` is blank

The browser app was not built, or JavaScript is off. Run
`make build-frontend` and restart.

## Signing in with an address in the browser fails

This is a [known limitation](../known-limitations.md#signing-in). Use the
[curl walkthrough](./first-oidc-flow.md).

## `/__dev/audit` gives 404, or no code is printed

`.dev.vars` must contain `WRANGLER_LOCAL="1"` exactly. Restart
`wrangler dev` after changing it.

## Registering a client gives 400

`missing or invalid CSRF token` means that the header `X-CSRF-Token` or the
cookie is missing. Fetch both again, as in
[step 6](./first-local-run.md#step-6-register-an-application).

## `/token` gives `invalid_grant`

- More than a minute has passed since `/authorize`.
- The code was already used, also by an attempt that failed.
- `redirect_uri` or the verifier is not the one that belongs to the code.
- The user signed in during the flow; see
  [Known limitations](../known-limitations.md#signing-in).

## `/token` gives `invalid_client`

The client is not registered in this database. After a
[reset](./resetting.md) you must register it again.

## `/token` or sign-in gives 500

A secret is missing or damaged. Look for a line with
`"category":"config"` in the log. If you see nothing, set
`LOG_EMIT_SENSITIVE="1"` and try again. When in doubt, repeat
[steps 2 and 3](./first-local-run.md#step-2-generate-the-secrets).

## Tokens cannot be verified

`/jwks.json` must list the `kid` that is in the token's header, and the key
must belong to the private one in `.dev.vars`. If you generated a new key,
delete the row in `jwt_signing_keys` and repeat step 3.
