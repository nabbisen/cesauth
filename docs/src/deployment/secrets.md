# Secrets & environment variables

Secrets and plain variables are read by the same Worker, but live in
different places:

| | Local development | Production |
|---|---|---|
| Secrets | `.dev.vars` at the repository root | `wrangler secret put NAME` |
| Variables | `[vars]` in `wrangler.toml`; `.dev.vars` overrides | `[vars]` in `wrangler.toml` |

`.dev.vars` is git-ignored. Never commit it.
[First local run](../beginner/first-local-run.md) shows how to create one.

Production secrets cannot be read back. **Store each value in your own
secret store before you set it.**

## Secrets

| Name | Required | Purpose | Generate with |
|---|---|---|---|
| `JWT_SIGNING_KEY` | yes | Signs access and ID tokens. Ed25519, PKCS#8 PEM. | `openssl genpkey -algorithm ed25519` |
| `SESSION_COOKIE_KEY` | yes | Signs session cookies. At least 16 bytes. | `openssl rand -base64 48` |
| `ADMIN_API_KEY` | for setup | The first administrator credential for `/admin/*`. | `openssl rand -hex 32` |
| `TOTP_ENCRYPTION_KEY` | for TOTP | Encrypts authenticator-app secrets. Exactly 32 bytes, standard base64. See [TOTP](./totp.md). | `openssl rand -base64 32` |
| `TURNSTILE_SECRET` | no | Checks Turnstile responses. See [Turnstile](../expert/turnstile.md) before you set it. | Cloudflare dashboard |
| `MAILER_PROVIDER_URL` | one mail option | Provider endpoint. See [Email delivery](./email-delivery.md). | your provider |
| `MAILER_PROVIDER_AUTH_HEADER` | with the above | The full `Authorization` header value. | your provider |
| `MAILER_PROVIDER_FROM_ADDRESS` | with the above | Sender address. | |
| `MAILER_PROVIDER_FROM_NAME` | no | Sender name. | |

Removing `ADMIN_API_KEY` disables only that key. Admin tokens issued in the
console keep working; [disable those too](../expert/admin-operations.md#admin-tokens).

Older notes mention `MAGIC_LINK_MAIL_API_KEY` and
`MAILER_API_KEY`. The code reads neither.

## Variables

All values are strings. The first group must be set, or most requests
answer `500`; the shipped `wrangler.toml` sets them all.

| Name | Shipped value | Meaning |
|---|---|---|
| `ISSUER` | `https://auth.example.com` | The `iss` of every token. Exact public URL, no trailing slash. |
| `JWT_KID` | `cesauth-2026-01` | Key id stamped on tokens. Must match a `jwt_signing_keys` row. |
| `ACCESS_TOKEN_TTL_SECS` | `600` | Access-token lifetime. |
| `REFRESH_TOKEN_TTL_SECS` | `2592000` | Absolute lifetime of a refresh-token family (30 days). |
| `MAGIC_LINK_TTL_SECS` | `600` | Magic-link code lifetime. |
| `WEBAUTHN_RP_ID` | `auth.example.com` | Hostname passkeys are bound to. |
| `WEBAUTHN_RP_NAME` | `cesauth` | Name shown when a passkey is created. |
| `WEBAUTHN_RP_ORIGIN` | `https://auth.example.com` | Origin of the sign-in pages. |

The rest are optional:

| Name | Default | Meaning |
|---|---|---|
| `SESSION_TTL_SECS` | `604800` | Absolute session lifetime (7 days). |
| `SESSION_IDLE_TIMEOUT_SECS` | `1800` | Ends a session unused for this long (30 minutes). `0` disables it. |
| `REFRESH_TOKEN_IDLE_TIMEOUT_SECS` | `1209600` | Ends a refresh family not used for this long (14 days). `0` disables it. Must not exceed `REFRESH_TOKEN_TTL_SECS`; [an invalid pair breaks most endpoints](../expert/oidc-tokens.md#ttls). |
| `PENDING_AUTHORIZE_TTL_SECS` | `600` | How long an `/authorize` request waits for the user to sign in. |
| `AUTH_CODE_TTL_SECS` | `60` | Authorization-code lifetime. |
| `REFRESH_RATE_LIMIT_THRESHOLD` | `5` | Refreshes allowed per family per window. `0` disables. |
| `REFRESH_RATE_LIMIT_WINDOW_SECS` | `60` | That window. |
| `INTROSPECTION_RATE_LIMIT_THRESHOLD` | `600` | Introspections allowed per client per window. `0` disables. |
| `INTROSPECTION_RATE_LIMIT_WINDOW_SECS` | `60` | That window. |
| `TOTP_ENCRYPTION_KEY_ID` | none | Label stored beside each TOTP secret. Set it with the key. |
| `TURNSTILE_SITEKEY` | empty | Read, but no page shows the widget yet. |
| `AUDIT_RETENTION_DAYS` | `365` | Audit rows older than this are deleted daily. `0` keeps them. |
| `AUDIT_RETENTION_TOKEN_INTROSPECTED_DAYS` | `30` | Meant to delete introspection rows sooner. [Has no effect today](../known-limitations.md#operations). |
| `AUDIT_EXPORT_MAX_ROWS` | `10000` | Most rows one audit export returns. |
| `SESSION_INDEX_AUTO_REPAIR` | `false` | `true` lets the daily run repair the session index; otherwise it only reports. |
| `SESSION_INDEX_REPAIR_BATCH_LIMIT` | `1000` | Rows checked per repair run. |
| `SECURITY_HEADERS_CSP` | built in | Fallback policy. See [Security headers](./security-headers.md). |
| `SECURITY_HEADERS_STS` | built in | `Strict-Transport-Security` value. |
| `SECURITY_HEADERS_DISABLE_HTML_ONLY` | unset | Debugging only. |
| `LOG_LEVEL` | `info` | `trace`, `debug`, `info`, `warn` or `error`. |
| `LOG_EMIT_SENSITIVE` | `0` | `1` also logs the `auth`, `session`, `crypto` and `magic` categories. |
| `WRANGLER_LOCAL` | `0` | Opens developer endpoints and prints sign-in codes. **Never `1` on a deployed Worker.** |

## Rotation

`wrangler secret put` takes effect at once. It does not wait for the next
deploy.

### JWT signing key

Do this in a quiet period. The new key goes live at step 3 and the new
`JWT_KID` at step 4, so tokens issued between the two carry the old key id
and are rejected by clients.

1. Generate the key and derive `$PUBKEY`, as in
   [step 4 of the first deployment](./production.md#step-4--generate-the-signing-key),
   with a new key id such as `cesauth-2026-07`.
2. Register the public half, and set the new `JWT_KID` in `wrangler.toml`:
   ```sh
   wrangler d1 execute cesauth --remote --command "
     INSERT INTO jwt_signing_keys (kid, public_key, alg, created_at, retired_at)
     VALUES ('cesauth-2026-07', '$PUBKEY', 'EdDSA', strftime('%s','now'), NULL);"
   ```
3. Replace the private key: `wrangler secret put JWT_SIGNING_KEY < "$KEY"`
4. Immediately run `make build-frontend && wrangler deploy`.
5. When the last old token has expired (one `ACCESS_TOKEN_TTL_SECS`, 10
   minutes by default, plus the time your clients cache `/jwks.json`),
   delete the old row:
   ```sh
   wrangler d1 execute cesauth --remote --command \
     "DELETE FROM jwt_signing_keys WHERE kid = 'cesauth-2026-01';"
   ```

**Setting `retired_at` does not retire a key.** cesauth currently ignores
that column: the key stays in `/jwks.json` and is still trusted. Deleting
the row is the only way to stop trusting it.

If the old key leaked, delete its row right after step 4 and follow
[Disaster recovery](./disaster-recovery.md#a-jwt-signing-key-leaked).

### Other secrets

| Secret | Effect of replacing it |
|---|---|
| `SESSION_COOKIE_KEY` | Signs everyone out. |
| `ADMIN_API_KEY` | The old key stops working. Update your scripts. |
| `TOTP_ENCRYPTION_KEY` | **Locks out every user with an authenticator app.** See [TOTP](./totp.md#replacing-the-encryption-key) first. |
| `MAILER_PROVIDER_AUTH_HEADER` | The next mail uses the new value. |
