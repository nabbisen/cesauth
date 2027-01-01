# Integrating an application

For developers who want their application to sign users in with cesauth.

**Read [Known limitations](./known-limitations.md) first.** Some of them
affect every application, for example that a client's `allowed_scopes` are
not enforced.

## In short

cesauth is an OpenID Connect provider. Use an OIDC library for your
language, and give it:

| Setting | Value |
|---|---|
| Issuer | The address of the deployment, such as `https://auth.example.com` |
| Flow | Authorization code **with PKCE** (`S256`). Always required. |
| Client id and secret | From [registration](#registering-a-client) |
| Scopes | `openid`, plus `profile` and `email` if you need them |
| Signature algorithm | `EdDSA` (Ed25519). Check that your library supports it; many need it to be allowed explicitly. |

The library finds everything else at
`/.well-known/openid-configuration`.

## Registering a client

An operator does this in the console at `/admin/console/clients`, or with
the API and an [admin token](./expert/admin-console.md#admin-tokens) of the
role `operations` or higher. The API also needs a CSRF token and its cookie:

```sh
B=https://auth.example.com
read -rs ADMIN                      # paste the admin token
CSRF=$(curl -s -c jar -H "Authorization: Bearer $ADMIN" \
  "$B/admin/console/clients.json" | jq -r .csrf_token)
client() { curl -s -b jar -X POST "$B/admin/console/clients$1" \
  -H "Authorization: Bearer $ADMIN" -H "X-CSRF-Token: $CSRF" \
  -H 'Content-Type: application/json' -d "$2"; }

client '' '{
  "id": "my-app",
  "name": "My Application",
  "client_type": "confidential",
  "redirect_uris": ["https://my-app.example.com/callback"],
  "allowed_scopes": ["openid", "profile", "email", "offline_access"],
  "token_auth_method": "client_secret_basic"
}'
```

**The answer contains `client_secret`, once.** cesauth keeps only a hash. If
you lose it, replace it.

| Field | Meaning |
|---|---|
| `id` | The `client_id`. You choose it; at most 128 printable ASCII characters. |
| `client_type` | `confidential` for a server that can keep a secret, `public` for browser and mobile apps. Cannot be changed later. |
| `redirect_uris` | Where users may be sent back to. Complete addresses without `#`. The request must match one of them **exactly**, including a slash at the end. |
| `allowed_scopes` | From `openid`, `profile`, `email`, `offline_access`. **Recorded, but not enforced yet.** |
| `token_auth_method` | `none` for public clients. For others `client_secret_basic` (header) or `client_secret_post` (form field). Only the one you register is accepted. |
| `audience` | Only for [introspection](./expert/oidc-tokens.md). When set, the client can ask only about access tokens for this audience. **Without it, a confidential client can ask about the tokens of every client.** |

### Changing it

| Request | Does |
|---|---|
| `client /my-app '{…}'` | Replaces the settings. **Send all fields**; only `token_auth_method` is kept when missing. |
| `client /my-app/rotate-secret '{}'` | Makes a new secret. The old one stops working at once. |
| `client /my-app/delete '{}'` | Deletes the client. Refreshing stops at once; access tokens stay valid until they expire. |

## The flow

1. Send the browser to `/authorize` with `response_type=code`, `client_id`,
   `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge` and
   `code_challenge_method=S256`.
2. The user comes back to your `redirect_uri` with `code` and `state`.
   Check `state`.
3. From your server, send the code and the PKCE verifier to `/token` within
   one minute.
4. Check the ID token: signature, `iss`, `aud`, `exp` and `nonce`.

[Your first OIDC flow](./beginner/first-oidc-flow.md) shows each request.

If the request in step 1 is wrong, for example because the redirect address
is not registered, the user sees a JSON error from cesauth. They are not
sent back to you.

### `prompt` and `max_age`

| Parameter | Effect |
|---|---|
| `prompt=none` | Never shows a page. Returns `error=login_required` if there is no session. |
| `prompt=login` | Always asks the user to sign in |
| `max_age=N` | Asks again if the last sign-in was more than `N` seconds ago |

## Tokens

| Token | Lifetime | Use |
|---|---|---|
| Authorization code | 60 seconds, once | Exchange it at `/token` |
| Access token | 10 minutes | For APIs that trust cesauth |
| ID token | 1 hour | Tells you who signed in |
| Refresh token | 30 days in total, 14 days without use | Gets new tokens. Always issued, also without `offline_access`. |

These are the defaults; the operator can change all but the ID token's.

**Claims in the ID token:** `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`,
`nonce`, with `email` also `email` and `email_verified`, and with `profile`
also `name` if the user has one.

- **Use `sub` to recognise the user**, never the address, which can change.
- **`email_verified` can be `false`.** Do not link accounts by address then.
- Read the claims from the ID token. `/userinfo` returns the same kind of
  claims for an access token, and is useful when they may have changed.

### Refresh tokens work once

Each use returns a new refresh token. Save it before you do anything else.
If an old one is used again, cesauth assumes that it was stolen and ends the
whole chain, and the user must sign in again. So make sure that two parts of
your application never refresh at the same time.

## Signing out

End your own session, and send the refresh token to `/revoke`. This does not
end the user's cesauth session: the next sign-in may need no input. There is
no single logout.

## Errors from `/token`

| `error` | Status | What to do |
|---|---|---|
| `invalid_grant` | 400 | The code or refresh token is expired, used, or belongs to another client or address. **Do not repeat the request.** Start again at `/authorize`. |
| `invalid_client` | 401 | Wrong id or secret, or the secret was sent in another way than registered |
| `invalid_request` | 400 | Something is missing or malformed |
| `invalid_scope` | 400 | A refresh asked for more than the original scopes |
| `unsupported_grant_type` | 400 | Only `authorization_code` and `refresh_token` exist |
| `invalid_request` | 429 | Too many requests. Wait as long as `Retry-After` says. |
| `server_error` | 500 | A problem in cesauth |

The answer never says more than this, so that it cannot help an attacker.
The operator finds the reason in the audit log.
[Error codes](./appendix/error-codes.md) covers the other endpoints.
