# First local run

At the end of this chapter, cesauth runs at `http://localhost:8787`, and one
application is registered.

Wrangler simulates the database and all other Cloudflare services on your
computer, in `.wrangler/state/`. **You do not need to create anything at
Cloudflare**, and the `REPLACE_WITH_…` values in `wrangler.toml` can stay.

## Step 1: Create the database

```sh
wrangler d1 migrations apply cesauth --local
```

Confirm if asked. It should report every file in `migrations/` as applied.

## Step 2: Generate the secrets

Locally, secrets are in the file `.dev.vars`, which git ignores.

```sh
openssl genpkey -algorithm ed25519 -out .wrangler/dev-jwt.pem
{
  printf 'JWT_SIGNING_KEY="'; cat .wrangler/dev-jwt.pem; printf '"\n'
  echo "SESSION_COOKIE_KEY=\"$(openssl rand -base64 48 | tr -d '\n')\""
  echo 'ADMIN_API_KEY="dev-admin"'
  echo 'WRANGLER_LOCAL="1"'
} > .dev.vars
```

| Name | For |
|---|---|
| `JWT_SIGNING_KEY` | Signing tokens |
| `SESSION_COOKIE_KEY` | Signing the session cookie |
| `ADMIN_API_KEY` | Your password for the admin API |
| `WRANGLER_LOCAL` | Turns on development mode: codes are printed instead of mailed, and `/__dev/…` works |

> **Never use these values or `WRANGLER_LOCAL="1"` on a server that others
> can reach.**

## Step 3: Register the public key

Applications check tokens with the public half of the key, which cesauth
reads from the database:

```sh
PUBKEY=$(openssl pkey -in .wrangler/dev-jwt.pem -pubout -outform DER \
  | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=\n')

wrangler d1 execute cesauth --local --command "
  INSERT INTO jwt_signing_keys (kid, public_key, alg, created_at, retired_at)
  VALUES ('cesauth-2026-01', '$PUBKEY', 'EdDSA', strftime('%s','now'), NULL);"
```

`cesauth-2026-01` is the value of `JWT_KID` in `wrangler.toml`. The two must
be equal.

## Step 4: Start

```sh
make build-frontend
wrangler dev
```

The first build takes several minutes. Leave this running and use **a second
terminal** from here on. There, change to the same directory and
[set `PATH`](./prerequisites.md#get-the-code) again.

`wrangler dev` reads `.dev.vars` only when it starts. Restart it after a
change.

## Step 5: Check

```sh
curl -s http://localhost:8787/.well-known/openid-configuration | jq .issuer
curl -s http://localhost:8787/jwks.json | jq '.keys[].kid'
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8787/__dev/audit
```

You should see `"https://auth.example.com"`, `"cesauth-2026-01"` and `200`.
The issuer is a fixed value from `wrangler.toml` and does not matter locally.

## Step 6: Register an application

Admin requests that change clients need a CSRF token, also from scripts. The
first command fetches one, together with its cookie:

```sh
B=http://localhost:8787
CSRF=$(curl -s -c admin.jar -H 'Authorization: Bearer dev-admin' \
  "$B/admin/console/clients.json" | jq -r .csrf_token)

curl -s -b admin.jar -X POST "$B/admin/console/clients" \
  -H 'Authorization: Bearer dev-admin' \
  -H "X-CSRF-Token: $CSRF" \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "demo-cli",
    "name": "Demo",
    "client_type": "public",
    "redirect_uris": ["http://localhost:8787/callback"],
    "allowed_scopes": ["openid", "profile", "email", "offline_access"],
    "token_auth_method": "none"
  }' | jq .
```

The answer repeats the client. A *public* client has no secret.

Next: [Your first OIDC flow](./first-oidc-flow.md).
