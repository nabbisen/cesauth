# Multi-environment workflow

Run at least two deployments: **production**, and a **staging** copy where
changes are tried first. They must not share anything: no database, no KV
namespace, no secret, no hostname.

The simplest arrangement is a separate checkout or a separate Cloudflare
account for each, with the shipped single-environment `wrangler.toml`.
Every command in this book then works as written. If you prefer one file
with named environments, read on.

## Named environments inherit almost nothing

In wrangler, `[env.staging]` **does not inherit** `[vars]`, D1, KV, R2 or
Durable Object bindings. Anything you leave out is missing in that
environment. A missing required variable gives you a Worker that deploys
and then answers `500`.

So copy every block, not only what differs:

```toml
# ---- staging ----
[env.staging]
name = "cesauth-staging"

[[env.staging.d1_databases]]
binding        = "DB"
database_name  = "cesauth-staging"
database_id    = "…"
migrations_dir = "migrations"

[[env.staging.kv_namespaces]]
binding = "CACHE"
id      = "…"

[[env.staging.r2_buckets]]
binding     = "ASSETS"
bucket_name = "cesauth-assets-staging"

[[env.staging.durable_objects.bindings]]
name       = "AUTH_CHALLENGE"
class_name = "AuthChallenge"
[[env.staging.durable_objects.bindings]]
name       = "REFRESH_TOKEN_FAMILY"
class_name = "RefreshTokenFamily"
[[env.staging.durable_objects.bindings]]
name       = "ACTIVE_SESSION"
class_name = "ActiveSession"
[[env.staging.durable_objects.bindings]]
name       = "RATE_LIMIT"
class_name = "RateLimit"

[env.staging.vars]
ISSUER                          = "https://staging-auth.example.com"
JWT_KID                         = "cesauth-staging-2026-01"
ACCESS_TOKEN_TTL_SECS           = "600"
REFRESH_TOKEN_TTL_SECS          = "2592000"
REFRESH_TOKEN_IDLE_TIMEOUT_SECS = "1209600"
MAGIC_LINK_TTL_SECS             = "600"
WEBAUTHN_RP_ID                  = "staging-auth.example.com"
WEBAUTHN_RP_NAME                = "Example (staging)"
WEBAUTHN_RP_ORIGIN              = "https://staging-auth.example.com"
TOTP_ENCRYPTION_KEY_ID          = "totp-staging-2026-01"
LOG_LEVEL                       = "debug"
LOG_EMIT_SENSITIVE              = "0"
WRANGLER_LOCAL                  = "0"

[env.staging.triggers]
crons = ["0 4 * * *"]
```

Add an `[env.production]` set in the same way if you want one. The
top-level `[build]`, `[assets]`, `[[migrations]]`, `main` and
`compatibility_date` are inherited.

Then every command needs the environment **and** that environment's
database name:

```sh
wrangler d1 migrations apply cesauth-staging --env staging --remote
wrangler secret put JWT_SIGNING_KEY --env staging < staging-key.pem
wrangler deploy --env staging
wrangler tail --env staging
```

> **Leaving out `--env` does not fail.** It acts on the top-level Worker.
> A secret rotated without `--env production` leaves the old value live in
> production.

## Promoting a change

1. **Locally:** `cargo test --workspace`, then `wrangler dev`.
2. **Staging:** back up, apply migrations, build the pages, deploy, and
   run the [smoke tests](./preflight.md#j--smoke-tests-after-the-deploy).
3. **Production:** the same commands with production's names.

Apply migrations **before** deploying the Worker that needs them. Keep the
gap short: some migrations rebuild tables, and the running Worker may not
work against the new shape. See
[Schema migrations](./migration-procedures.md).

Do not skip staging for a schema migration. An emergency security fix is
the one good reason to go straight to production, and should be written up
afterwards.

## Data between environments

Production data does not belong in staging. The redacting copy tool
[does not work end to end today](./data-migration.md), and its redaction
leaves email addresses in the audit log. Fill staging with synthetic users.

## Several production regions

Treat each region as its own environment, with its own issuer, database
and keys. cesauth has no tooling to coordinate them; script the sequence
and stop at the first failure.
