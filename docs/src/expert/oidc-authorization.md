# Authorization Code + PKCE

`GET /authorize` starts a sign-in. It either returns a code at once,
because the user already has a session, or sends the user to `/login`.

## Parameters

| Name | Required | Notes |
|---|---|---|
| `response_type` | yes | Must be `code` |
| `client_id` | yes | A registered client |
| `redirect_uri` | yes | Must match a registered value exactly |
| `code_challenge` | when the client requires PKCE, which is the default | Base64url SHA-256 of the verifier |
| `code_challenge_method` | yes | `S256` |
| `scope` | no | Space separated. Include `openid` to get an ID token. |
| `state` | no, but send it | Returned unchanged. Your application must check it. |
| `nonce` | no, but send it | Copied into the ID token. Your application must check it. |
| `prompt` | no | [`none` or `login`](./oidc-prompt-max-age.md) |
| `max_age` | no | [Seconds](./oidc-prompt-max-age.md) |

The scope is **not** compared with the client's `allowed_scopes`. See
[Known limitations](../known-limitations.md#tokens-and-sessions).

## Flow

```text
GET /authorize
  ├─ check the client, redirect_uri, PKCE, prompt and max_age
  │    └─ on failure: JSON error, no redirect
  ├─ read the session cookie, ask the ActiveSession object about it
  │
  ├─ usable session
  │    └─ 302 to redirect_uri?code=…&state=…
  │
  ├─ no usable session, prompt=none
  │    └─ 302 to redirect_uri?error=login_required&state=…
  │
  └─ no usable session
       ├─ store the request in an AuthChallenge object
       ├─ set the __Host-cesauth_pending cookie
       └─ 302 to /login
              └─ after sign-in: 302 to redirect_uri?code=…&state=…
```

A session is usable when its cookie verifies, it has not been revoked, it is
recent enough for `max_age`, and the client did not send `prompt=login`.

## Errors

Apart from `login_required`, errors are shown to the user as JSON and are
**not** sent to your `redirect_uri`:

| Problem | Response |
|---|---|
| Unknown or missing `client_id` | `401 {"error":"invalid_client"}` |
| `redirect_uri` not registered | `400 {"error":"invalid_request"}` |
| `response_type` is not `code` | `400 {"error":"invalid_request"}` |
| PKCE missing, or not `S256` | `400 {"error":"invalid_request"}` |
| `prompt=consent` or `select_account` | `400 {"error":"invalid_request"}` |

This differs from RFC 6749, which asks for most errors to be redirected.
Your application will not hear about them, so test your request first.

## Codes

A code works once and expires after `AUTH_CODE_TTL_SECS`, 60 seconds by
default. It is bound to the client, the `redirect_uri` and the PKCE
challenge. If two requests redeem the same code at the same time, exactly
one succeeds, because the code lives in a Durable Object that handles one
request at a time.

## The pending cookie

`__Host-cesauth_pending` holds only a random handle that points to the
stored request. It is not signed, because it says nothing about who the user
is: someone who changes it can at most lose the request, and guessing
another person's handle is not practical. The stored request is deleted when
it is used, or after `PENDING_AUTHORIZE_TTL_SECS`, 10 minutes by default.
It is not tied to an IP address or browser.
