# Tokens and refresh rotation

`POST /token` takes a form body and answers JSON. It supports two grants:
`authorization_code` and `refresh_token`.

## Client authentication

| `token_auth_method` | How to send credentials |
|---|---|
| `none` | `client_id` in the body. For public clients, which rely on PKCE. |
| `client_secret_basic` | HTTP Basic header |
| `client_secret_post` | `client_id` and `client_secret` in the body |

A confidential client must authenticate for **both** grants. A failure is
`401 {"error":"invalid_client"}`.

## Exchanging a code

```text
POST /token  grant_type=authorization_code
  ├─ authenticate the client
  ├─ take the code from its AuthChallenge object (works once)
  ├─ check client_id, redirect_uri and code_verifier
  ├─ start a refresh token family
  └─ sign the access token, and an ID token if scope has openid
```

```json
{
  "access_token":  "eyJ…",
  "token_type":    "Bearer",
  "expires_in":    600,
  "refresh_token": "…",
  "scope":         "openid email",
  "id_token":      "eyJ…"
}
```

An unknown, expired, used or mismatched code always gives
`400 {"error":"invalid_grant"}`. The operational log says which.

## Refresh rotation

Every refresh returns a **new** refresh token and retires the old one. All
tokens from one sign-in form a *family*.

| Presented token | Result |
|---|---|
| The current one | New tokens |
| A retired one | The whole family is revoked; `invalid_grant` |
| Any token of a revoked or expired family | `invalid_grant` |

If a retired token comes back, someone may have stolen it. cesauth cannot
tell the thief from the real client, so it stops both (RFC 9700 §4.14.2).
Your application must therefore store the new token before it uses it, and
must not refresh the same token from two places at once.

Refreshing is limited to 5 attempts per family in 60 seconds. Beyond that
the answer is `429` with `Retry-After`.

Rotation must not happen twice at the same moment, which is why each family
is a Durable Object and not a database row.

### The reference model

**The normative description of the family lifecycle** (RFC 118) is an
executable reference model, `crates/core/src/ports/store/family_model.rs`. It
states seven invariants: a single live jti; rotation kills the predecessor;
revocation is absorbing; rotation bookkeeping; forensic fidelity; expiry, in the
order revoked → absolute → idle → jti; and `init` uniqueness. It is small enough
to review line by line, and where prose elsewhere (including this page)
disagrees with it, the model is the specification.

The stores are held to it by generated adversarial sequences — replayed jtis,
rotate-after-revoke, invented jtis, jtis evicted past the 16-entry retired ring,
clock jumps across both deadlines — run in lockstep with the model, comparing
every outcome and the full post-state
(`crates/adapter-test/src/store/refresh_family_proptests.rs`). **That harness
runs against the in-memory store.** The Durable Object is not host-testable, so
the model is not verified against it, and generated *sequences* say nothing about
concurrency.

## Access token claims

```json
{
  "iss":   "https://auth.example.com",
  "sub":   "<user id>",
  "aud":   "<client id>",
  "iat":   1715712445,
  "exp":   1715713045,
  "jti":   "<uuid>",
  "scope": "openid profile email",
  "cid":   "<client id>"
}
```

`cid` is a cesauth addition that repeats the client id. There is no tenant
claim.

## ID token claims

| Claim | Present |
|---|---|
| `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time` | Always |
| `nonce` | If `/authorize` was sent one |
| `email`, `email_verified` | With scope `email`, if the user has an address |
| `name` | With scope `profile`, if the user has a display name |

An ID token is valid for one hour. That is fixed in the code. Read
[the caution about `auth_time`](./oidc-prompt-max-age.md#auth_time).

## Revocation

`POST /revoke` with `token=…` revokes the whole refresh token family. It
answers `200` in every case, so that nobody can use it to test tokens (RFC
7009). A confidential client must authenticate, and the family must belong
to the client that asks; otherwise nothing is revoked, although the answer
is still `200`.

Access tokens cannot be revoked. They are valid until they expire, 10
minutes by default. Lower `ACCESS_TOKEN_TTL_SECS` if that is too long.

## TTLs

Set in `wrangler.toml` under `[vars]`. All values are seconds.

| Variable | Default | Applies to |
|---|---|---|
| `ACCESS_TOKEN_TTL_SECS` | none; the shipped file sets 600 (10 min) | Access tokens |
| `REFRESH_TOKEN_TTL_SECS` | none; the shipped file sets 2592000 (30 days) | Refresh family, **absolute limit** |
| `REFRESH_TOKEN_IDLE_TIMEOUT_SECS` | 1209600 (14 days) | Refresh family, **idle limit**; `0` turns it off |
| `AUTH_CODE_TTL_SECS` | 60 | Codes |
| `PENDING_AUTHORIZE_TTL_SECS` | 600 (10 min) | A sign-in in progress |
| `MAGIC_LINK_TTL_SECS` | none; the shipped file sets 600 (10 min) | Magic-link codes |
| `SESSION_TTL_SECS` | 604800 (7 days) | [Sessions](./sessions.md), absolute limit |
| `SESSION_IDLE_TIMEOUT_SECS` | 1800 (30 min) | [Sessions](./sessions.md), idle limit |

**Refresh family lifetime (RFC 139).** A refresh family stops working at the
earlier of two deadlines: `created_at + REFRESH_TOKEN_TTL_SECS` (the absolute
cap, however often it is rotated) and `last_rotated_at +
REFRESH_TOKEN_IDLE_TIMEOUT_SECS` (the idle window, which moves with every
rotation). Expired means `now >= deadline`. `0` disables the idle window; the
absolute cap cannot be disabled.

**An invalid pair is refused, but not at startup.** A Worker has no startup
phase that can fail: configuration is read on each request that needs it, and
the pair is checked there. A cap that is not positive, a negative idle window,
or an idle window longer than the cap makes every such request fail with `500`
until the variables are corrected. The response carries no detail; the Worker's
log names the variable. The deployment itself succeeds and looks healthy, and
nothing checks the pair at deploy time, so check it before you deploy
([pre-flight checklist](../deployment/preflight.md)).

The damage is not confined to `/token`. Measured with an invalid pair, the
discovery document, `/authorize`, `/token`, `/introspect`, `/revoke`,
`/userinfo` and `/magic-link/request` all returned `500`, while the login page,
the JWKS and unregistered routes kept answering; the scheduled sweeps load the
same configuration and fail the same way. That is deliberate — an invalid pair
is never applied — but it means a typo in either variable takes the OIDC
endpoints and magic-link sign-in down until it is fixed.

- **Enforced by the family store at rotation.** An expired family is revoked in
  the same write, and `/token` answers `invalid_grant`, as for a revoked family.
- **No deadline is stored.** Both are computed at check time from the current
  configuration, so lowering either value shortens every live family at once.
- **The refresh token carries no expiry.** Its format is
  `base64url("{family_id}.{jti}")`; a token with any other number of parts is
  malformed.
- **Introspection** reports a live family's `exp` as the earlier deadline, and a
  family past a deadline as inactive with `x_cesauth.family_state = "expired"`.
  Introspection never revokes.
