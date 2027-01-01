# Wrangler configuration

`wrangler.toml` at the repository root is the contract between the Worker
and Cloudflare. It ships ready for production, with two placeholder ids for
you to fill in. Local development ignores the ids.

## Use the pinned version

The repository pins wrangler in `package.json`. Install it with `npm ci`
and put it on your `PATH` once per shell:

```sh
npm ci
export PATH="$PWD/node_modules/.bin:$PATH"
```

A global wrangler may be another version with other defaults. Every
command in this book assumes the pinned one.

## Local by default

`wrangler d1 execute`, `wrangler d1 migrations apply` and `wrangler kv key …`
act on the **local** simulation unless you pass `--remote`. They succeed
either way, so a forgotten `--remote` looks like success. `wrangler secret`,
`wrangler deploy` and `wrangler tail` always act on Cloudflare.

## Bindings

| Binding | Kind | Used for |
|---|---|---|
| `DB` | D1 | Users, clients, tenancy, audit log |
| `CACHE` | KV | Audit-chain checkpoint and alarm, results of the daily tasks, Turnstile flags. Despite its name, [not disposable](../expert/storage.md#kv-is-small-but-not-disposable). |
| `AUTH_CHALLENGE` | Durable Object | Authorization codes, magic links, ceremonies |
| `REFRESH_TOKEN_FAMILY` | Durable Object | Refresh-token rotation |
| `ACTIVE_SESSION` | Durable Object | Sessions |
| `RATE_LIMIT` | Durable Object | Rate-limit counters |
| `ASSETS` | R2 | Declared, not used by the code yet |
| `MAGIC_LINK_MAILER` | Service binding, optional | [Mail delivery](./email-delivery.md) |

The code looks bindings up by name, so do not rename them. The ids and
bucket names are yours to change.

Separately, `[assets]` tells Cloudflare to serve the browser pages from
`crates/frontend/dist`. That directory is created by `make build-frontend`
and is not in the repository, so build it before `wrangler dev` or
`wrangler deploy`.

## Variables and secrets

`[vars]` holds non-secret settings. Secrets are set with
`wrangler secret put` and never appear in the file. Both are listed in
[Secrets & environment variables](./secrets.md).

## Environments

Named environments such as `[env.staging]` **do not inherit** `[vars]` or
any binding from the top level. Each one must repeat everything it needs.
See [Multi-environment workflow](./environments.md).

## Build command

`[build] command` runs on both `wrangler dev` and `wrangler deploy`. It
pins `worker-build` to an exact version on purpose: a later one broke the
build. Leave it as shipped, and read the comment above it before you
change it.
