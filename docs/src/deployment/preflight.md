# Pre-flight checklist

Confirm this list before the first production deploy and before a large
upgrade. It holds only the checks. The procedure is in
[Your first production deployment](./production.md), and each item links
to its own chapter where there is one.

If you use named environments, add `--env production` to every `wrangler`
command below ([why](./environments.md)).

## A — Cloudflare account and billing

- [ ] The account is on the **Workers Paid** plan. The Durable Object
      classes in `wrangler.toml` cannot be deployed on Free, and the daily
      maintenance run can exceed Free limits.
- [ ] R2 is enabled. One bucket is bound (`cesauth-assets`); cesauth does
      not use it yet, but the binding must resolve.
- [ ] If you deploy from CI, the API token can edit Workers scripts, KV,
      R2 and D1, and nothing more.
- [ ] Billing alerts are on. The table to watch is `audit_events`.

## B — Resources

- [ ] The D1 `database_id` and KV `id` in `wrangler.toml` are real values,
      not `REPLACE_WITH_…`.
- [ ] The R2 bucket named in `wrangler.toml` exists.

## C — Schema

- [ ] Nothing is left to apply:
      ```sh
      wrangler d1 migrations list cesauth --remote
      ```

## D — Secrets

- [ ] `wrangler secret list` shows:
  - [ ] `JWT_SIGNING_KEY`
  - [ ] `SESSION_COOKIE_KEY`
  - [ ] `ADMIN_API_KEY`
  - [ ] `TOTP_ENCRYPTION_KEY`, if users may enrol authenticator apps
  - [ ] the mail settings, if you use the HTTPS provider
- [ ] Every value is also in your own secret store. Cloudflare cannot show
      them again.
- [ ] None of them is reused from local development or staging.

A missing secret does not fail the deploy. It fails the requests that need
it.

## E — Configuration

- [ ] `ISSUER` is the public URL, with no trailing slash.
- [ ] `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGIN` match that hostname.
- [ ] `JWT_KID` names a row in `jwt_signing_keys` that holds the public
      half of the current `JWT_SIGNING_KEY`.
- [ ] `TOTP_ENCRYPTION_KEY_ID` is set if the TOTP key is.
- [ ] `WRANGLER_LOCAL` is `"0"`.
- [ ] `LOG_EMIT_SENSITIVE` is `"0"`.
- [ ] `SECURITY_HEADERS_DISABLE_HTML_ONLY` is not set.
- [ ] `REFRESH_TOKEN_IDLE_TIMEOUT_SECS` is not greater than
      `REFRESH_TOKEN_TTL_SECS`. Nothing checks this at deploy time: an
      invalid pair deploys, then most endpoints answer `500`
      ([details](../expert/oidc-tokens.md#ttls)).
- [ ] `SESSION_TTL_SECS` and `SESSION_IDLE_TIMEOUT_SECS` suit your users.
      The defaults are 7 days and 30 minutes.
- [ ] `AUDIT_RETENTION_DAYS` covers your legal requirement. By default,
      audit rows older than 365 days are **deleted**.

## F — Cron Triggers

- [ ] `wrangler.toml` contains `[triggers]` with `crons = ["0 4 * * *"]`.
      It ships that way. See [Cron Triggers](./cron-triggers.md).

## G — Custom domain and TLS

- [ ] The hostname is attached as a **Custom Domain**, not a Route
      ([why](./custom-domains.md)).
- [ ] `https://` on that hostname answers with a valid certificate.

## H — Mail

- [ ] One route from [Email delivery](./email-delivery.md) is configured.
- [ ] A magic link sent to a real address arrived.

## I — Dependencies

- [ ] `cargo audit` is clean.
- [ ] The `audit.yml` workflow is green on the commit you deploy.

## J — Smoke tests after the deploy

- [ ] The issuer matches:
      ```sh
      curl -s https://auth.example.com/.well-known/openid-configuration | jq -r .issuer
      ```
- [ ] The signing key is listed:
      ```sh
      curl -s https://auth.example.com/jwks.json | jq -r '.keys[].kid'
      ```
- [ ] The sign-in page renders in a browser. A blank page means
      `make build-frontend` was not run before the deploy.
- [ ] The developer endpoints are closed (expect `404`):
      ```sh
      curl -s -o /dev/null -w '%{http_code}\n' https://auth.example.com/__dev/audit
      ```
- [ ] The day after, the daily maintenance run
      [is recorded](./cron-triggers.md#checking-that-it-ran).

## K — Backup baseline

- [ ] A first export is stored outside this Cloudflare account:
      ```sh
      wrangler d1 export cesauth --remote --output cesauth-baseline.sql
      ```

## L — People

- [ ] Someone is on call, and has the [runbook](./runbook.md) bookmarked.
- [ ] The emergency contacts are written down somewhere that does not
      depend on cesauth being up.
- [ ] You have read [Known limitations](../known-limitations.md) and told
      the teams affected.
