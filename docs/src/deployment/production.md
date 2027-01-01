# Your first production deployment

One ordered pass from an empty Cloudflare account to a registered client
and a first user. Run every command from the repository root, in this
order: several steps depend on the one before.

Once you are running, the [pre-flight checklist](./preflight.md) is the
list to confirm against, and the [runbook](./runbook.md) is the page for
day-to-day operation.

> **Read [Known limitations](../known-limitations.md) first.** Some
> functions are missing or do not work in the current release. Decide
> whether they block you before you provision anything.
>
> Deploying also means accepting the
> [terms of use](https://github.com/nabbisen/cesauth/blob/main/TERMS_OF_USE.md),
> which bind you to Cloudflare's own terms.

## Step 1 — Prepare your machine and account

- A Cloudflare account on the **Workers Paid** plan. The shipped
  configuration declares Durable Object classes that the Free plan
  cannot deploy.
- A zone on that account for the hostname you will use. The examples
  use `auth.example.com`.
- The tools from [Prerequisites](../beginner/prerequisites.md), including
  `trunk` and the `wasm32-unknown-unknown` target.

cesauth pins its own wrangler version. Install it, and put it first on
your `PATH` **once in every new shell**, so that `wrangler` always means
the pinned one:

```sh
npm ci
export PATH="$PWD/node_modules/.bin:$PATH"
wrangler login
```

## Step 2 — Create the Cloudflare resources

```sh
wrangler d1 create cesauth
wrangler kv namespace create CACHE
wrangler r2 bucket create cesauth-assets
```

Copy the D1 `database_id` and the KV `id` into `wrangler.toml`, replacing
the two `REPLACE_WITH_…` placeholders. If wrangler offers to edit the file
for you, decline: the bindings are already there.

The R2 bucket has no id to copy. cesauth does not read or write it today,
but the binding is declared, so the bucket has to exist. Durable Objects
need no step; they are created by the first deploy.

> **Every `wrangler d1` and `wrangler kv key` command needs `--remote` to
> reach production.** Without it, wrangler works on a local simulation and
> still reports success.

## Step 3 — Set the configuration

Edit `[vars]` in `wrangler.toml`:

```toml
ISSUER             = "https://auth.example.com"   # no trailing slash
WEBAUTHN_RP_ID     = "auth.example.com"
WEBAUTHN_RP_NAME   = "Example"                    # shown to users
WEBAUTHN_RP_ORIGIN = "https://auth.example.com"
JWT_KID            = "cesauth-2026-01"            # must match step 5
TOTP_ENCRYPTION_KEY_ID = "totp-2026-01"           # add this line
WRANGLER_LOCAL     = "0"
```

`WRANGLER_LOCAL` must stay `"0"`. Setting it to `"1"` exposes
`/__dev/audit` and `/__dev/stage-auth-code` to the internet and prints
sign-in codes to the log.

Every variable is described in
[Secrets & environment variables](./secrets.md).

## Step 4 — Generate the signing key

Generate the key into a file, because Cloudflare will never show a secret
again and you need its public half in the next step:

```sh
umask 077
KEY="$HOME/cesauth-jwt-2026-01.pem"
openssl genpkey -algorithm ed25519 -out "$KEY"
PUBKEY=$(openssl pkey -in "$KEY" -pubout -outform DER \
  | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=\n')
echo "$PUBKEY"    # 43 characters
```

Move the file to your secret store when you have finished step 6.

## Step 5 — Create the schema and register the public key

```sh
wrangler d1 migrations apply cesauth --remote

wrangler d1 execute cesauth --remote --command "
  INSERT INTO jwt_signing_keys (kid, public_key, alg, created_at, retired_at)
  VALUES ('cesauth-2026-01', '$PUBKEY', 'EdDSA', strftime('%s','now'), NULL);"
```

The `kid` must equal `JWT_KID` from step 3. If they differ, every token
names a key that `/jwks.json` does not list, and clients reject it.

## Step 6 — Set the secrets

```sh
wrangler secret put JWT_SIGNING_KEY < "$KEY"

openssl rand -base64 48 | tr -d '\n' | wrangler secret put SESSION_COOKIE_KEY

ADMIN_API_KEY=$(openssl rand -hex 32)
printf %s "$ADMIN_API_KEY" | wrangler secret put ADMIN_API_KEY

TOTP_KEY=$(openssl rand -base64 32)
printf %s "$TOTP_KEY" | wrangler secret put TOTP_ENCRYPTION_KEY
```

The first command offers to create the Worker; accept.

**Save the signing key, `$ADMIN_API_KEY` and `$TOTP_KEY` in your secret
store now.** None of them can be read back. Losing the TOTP key locks out
every user who has enrolled an authenticator app.

## Step 7 — Configure mail

Magic Link sign-in and invitations need a mail route. Without one, users
see "check your inbox" and nothing arrives. Set up one of the two options
in [Email delivery](./email-delivery.md) now. Do not skip this step, even
if you want your users to have passkeys: the first sign-in of every user
needs a mailed code.

## Step 8 — Check, build and deploy

```sh
cargo install cargo-audit    # once per machine
cargo audit

make build-frontend          # builds the sign-in and console pages
wrangler deploy
```

If `cargo audit` reports a vulnerability, stop and assess it before you
deploy. `make build-frontend` is required for every deploy: the output is
not in the repository, and without it the pages load blank.

## Step 9 — Attach the hostname

In the Cloudflare dashboard, open the Worker's settings, find **Domains &
Routes**, and add `auth.example.com` as a **Custom Domain**. Do not create
a DNS record for it yourself; Cloudflare adds the record and the
certificate. Details: [Custom domains & DNS](./custom-domains.md).

Then check that the deployment answers:

```sh
curl -s https://auth.example.com/.well-known/openid-configuration | jq -r .issuer
# https://auth.example.com

curl -s https://auth.example.com/jwks.json | jq -r '.keys[].kid'
# cesauth-2026-01
```

The first value must equal `ISSUER` exactly.

## Step 10 — Register your first client

Console writes need the admin key **and** a CSRF token with its matching
cookie. One read returns both:

```sh
BASE=https://auth.example.com
CSRF=$(curl -s -c cookies.txt -H "Authorization: Bearer $ADMIN_API_KEY" \
  "$BASE/admin/console/clients.json" | jq -r .csrf_token)

curl -s -b cookies.txt -X POST "$BASE/admin/console/clients" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "X-CSRF-Token: $CSRF" \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "my-app",
    "name": "My Application",
    "client_type": "confidential",
    "redirect_uris": ["https://my-app.example.com/callback"],
    "allowed_scopes": ["openid", "profile", "email"],
    "token_auth_method": "client_secret_basic"
  }'
rm cookies.txt
```

**The response shows `client_secret` once.** Store it now. If you lose it,
`POST /admin/console/clients/my-app/rotate-secret` issues a new one, using
the same three headers.

[Integrating an application](../integrating.md) explains each field and
what the application has to do.

## Step 11 — Create a first user

```sh
curl -s -X POST "$BASE/admin/users" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"email": "you@example.com", "display_name": "You"}'
```

Request a magic link for that address and confirm the mail arrives:

```sh
curl -s -X POST "$BASE/magic-link/request" \
  -H 'Content-Type: application/json' -d '{"email": "you@example.com"}'
```

The response is the same whether or not anything was sent, so judge by
the inbox. If nothing arrives, see
[Email delivery → Monitoring](./email-delivery.md#monitoring).

## Step 12 — Before real users arrive

- Take a first [backup](./backup-restore.md) and store it outside this
  Cloudflare account.
- Set up log retention and alerts: [Observability](./observability.md).
- After 04:00 UTC the next day, confirm that the
  [daily maintenance run](./cron-triggers.md#checking-that-it-ran) happened.
- Walk the [pre-flight checklist](./preflight.md) once, top to bottom.

## Releasing a new version later

```sh
wrangler d1 export cesauth --remote --output cesauth-$(date +%Y%m%d).sql
npm ci
wrangler d1 migrations apply cesauth --remote
make build-frontend
wrangler deploy
```

Read [Schema migrations](./migration-procedures.md) before you apply
migrations to a database that already holds passkeys.

## Rolling back

`wrangler rollback` returns to the previous Worker version. It does not
undo schema changes, and an older Worker may not run against a newer
schema. See [Disaster recovery](./disaster-recovery.md).
