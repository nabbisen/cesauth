# CSRF

Cross-site request forgery means that another website makes the user's
browser send a request that carries the user's cookies. Every route that
changes something relies on one of these defences. The per-route list is the
CSRF column of [Route contracts](./route-contracts.md).

| Defence | Used for | Why it works |
|---|---|---|
| **Token** | Forms | The form repeats a random value that is also in a cookie. Another site can neither read nor set that cookie. |
| **Exact JSON content type** | Passkey routes, account deletion | A browser asks permission before it sends `application/json` to another site, and cesauth never gives it. |
| **`Origin` check** | `POST /logout` | The browser says which site sent the request. |
| **`Authorization` header** | Machine clients, some admin actions | A browser never adds it by itself. |
| **`SameSite=Strict` cookie** | The admin cookie | The browser does not send it with requests that start on another site. |

## Which route uses what

| Routes | Defence |
|---|---|
| `POST /magic-link/request`, `/magic-link/verify` | Token for forms. A JSON request needs none. |
| `POST /me/security/…` forms, `/admin/t/…` forms | Token |
| `POST /accept-invite` | None needed: it changes nothing. The sign-in that follows uses a token. |
| `POST /webauthn/register/*`, `/webauthn/authenticate/finish`, `/me/security/delete-account` | Exact JSON content type |
| `POST /admin/login` and console forms | Token, plus the admin cookie being `Strict` |
| `POST /admin/console/clients…` | Token in the `X-CSRF-Token` header |
| `POST /admin/console/…` for tokens (disable), thresholds, bucket verify, preview and apply | Only the `Authorization` header is accepted; the admin cookie is ignored |
| `/api/v1/…` | `Authorization` header, or the `Strict` admin cookie |
| `/token`, `/introspect`, `/revoke` | Client credentials; no cookies are read |
| `POST /logout` | `Origin` must equal `WEBAUTHN_RP_ORIGIN`; if absent, `Referer` is checked; if both are absent, the request is refused |

`SameSite` treats all subdomains of one domain as the same site. Do not host
content you do not trust next to cesauth, for example on
`user-pages.example.com` beside `auth.example.com`.

## How the token works

1. A page or its `.json` endpoint creates 24 random bytes, sets them in the
   cookie `__Host-cesauth-csrf`, and returns the same value for the form.
2. The form sends it back as `csrf`, or a script as `X-CSRF-Token`.
3. The server compares the two in constant time. Missing or different values
   are refused with `400`.

The cookie is `HttpOnly`, `Secure` and `SameSite=Strict`. The token is not
tied to a session, and each new page replaces it, so a form left open in
another tab can fail; reloading fixes it.

If random numbers cannot be generated, the page fails. It never falls back
to a predictable token.

`GET /login` does not set this cookie, which is why the
[email form fails today](../known-limitations.md#signing-in).

## Scripts and `curl`

- Use the `Authorization` header where a route accepts it.
- For a console route that needs a token, fetch the matching `.json` page
  first, keep the cookie, and send the token back.
- For `/logout`, send an `Origin` header with cesauth's own origin.

## When you add a route

1. If it changes something and reads a cookie, it needs one of the first
   three defences. `SameSite` alone is not enough for user routes, because
   the session cookie is `Lax`.
2. For JSON, call `csrf::require_json_content_type`. Do not test the header
   with your own string comparison.
3. Add a test in which the request is refused, and one in which it succeeds.
4. Fill in the CSRF column in `route-contracts.md`.
