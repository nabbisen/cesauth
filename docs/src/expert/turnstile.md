# Rate limits and Turnstile

## Rate limits

Five operations are limited. Each counter is a Durable Object with a fixed
time window.

| Operation | Counted per | Limit | Over the limit |
|---|---|---|---|
| `POST /magic-link/request` | Email address | 5 in 5 minutes | The normal "check your inbox" page. No mail is sent. |
| `POST /magic-link/verify` | Sign-in attempt | 5 in 10 minutes | An error |
| `POST /api/v1/anonymous/begin` | Client IP | 20 in 5 minutes | `429` |
| `POST /token` with a refresh token | Token family | 5 in 60 seconds | `429` with `Retry-After` |
| `POST /introspect` | Client | 600 in 60 seconds | `429` with `Retry-After` |

Only the last two can be changed, with `REFRESH_RATE_LIMIT_THRESHOLD`,
`INTROSPECTION_RATE_LIMIT_THRESHOLD` and their `…_WINDOW_SECS`. The others
are constants in the code.

Authenticator-app codes have their own limit: five wrong codes end the
sign-in attempt.

**Everything else has no limit**, including passkey sign-in, the code
exchange at `/token` and administrator login. If you need protection there,
add a rate-limiting rule in Cloudflare in front of the Worker.

## Turnstile

> **The challenge is not shown on any page today.** The server part below is
> in place, but the sign-in page does not include the widget. Do not count
> on Turnstile as a protection. See
> [Known limitations](../known-limitations.md#signing-in).

The design is to challenge only suspicious traffic. When a magic-link
counter reaches three, cesauth sets a flag in KV for the rest of the
window. While it is set, the request must carry a valid
`cf-turnstile-response`:

| Situation | Result |
|---|---|
| No token | `400 invalid_request` |
| Token present, `TURNSTILE_SECRET` not set | `500 server_error` |
| Cloudflare rejects the token | `400 invalid_request` |
| Token accepted | The request goes on |

The flag is set even if you have not configured Turnstile. Because no page
shows the widget, further requests for that address fail until the window
ends.

`TURNSTILE_SITEKEY` is a public variable and `TURNSTILE_SECRET` a secret.
Setting them does not change anything until the widget exists.

### Why not always

A challenge on every sign-in is a burden for people with screen readers and
slow connections, and teaches users to click without reading. The rate limit
is the first line of defence.
