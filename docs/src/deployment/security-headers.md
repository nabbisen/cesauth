# Security response headers

The Worker adds security headers to the responses it produces. This page
lists them and the settings that change them. The design is in
[ADR-007](../expert/adr/007-security-response-headers.md).

## What is sent

On every normal Worker response:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` (server-rendered console pages: `no-referrer`) |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` |
| `Permissions-Policy` | Turns off camera, microphone, geolocation, payment, USB and similar features |

HTML responses also carry:

| Header | Value |
|---|---|
| `Content-Security-Policy` | Per page; scripts and styles need a nonce that changes on every request |
| `X-Frame-Options` | `DENY` |

No page uses `'unsafe-inline'`. The browser pages allow
`'wasm-unsafe-eval'`, which WebAssembly needs; it does not permit
JavaScript `eval`.

Two kinds of response do **not** carry them:

- Files under `/assets/`, which Cloudflare serves without running the
  Worker.
- A bare `500` caused by a failure outside the normal response path, such
  as a missing required variable.

> `includeSubDomains` applies below the hostname cesauth runs on. If you
> serve cesauth from a bare domain such as `example.com`, it covers all of
> your subdomains.

## Checking a deployment

Use a `GET`. A `HEAD` request (`curl -I`) is answered `405` and is missing
the page headers.

```sh
curl -s -D - -o /dev/null https://auth.example.com/login | grep -iE \
  'content-security|x-frame|x-content|referrer|strict-transport|permissions'
```

You should see all six. The same command against
`/.well-known/openid-configuration` shows the first four.

## Settings

All three are optional variables.

**`SECURITY_HEADERS_STS`** replaces the `Strict-Transport-Security` value,
for example to add `preload`. Browsers build the preload list in, and
leaving it takes months, so add it only on purpose.

**`SECURITY_HEADERS_CSP`** replaces the *fallback* policy, used by pages
that do not set their own: the admin sign-in page, the magic-link result
pages and some error pages. The browser pages and the server-rendered
console set their own policy, and this does not change them. In your
value:

- `{nonce}` is replaced with the request's nonce value. Write it as
  `'nonce-{nonce}'`.
- Without that placeholder, the nonce is added to any `script-src` and
  `style-src` you list, and `'unsafe-inline'` is removed.

**`SECURITY_HEADERS_DISABLE_HTML_ONLY`** set to `"true"` drops the fallback
policy and `X-Frame-Options` from the pages that rely on them. It is for
debugging. The [pre-flight checklist](./preflight.md#e--configuration)
confirms it is unset.

## See also

- [Security policy](https://github.com/nabbisen/cesauth/blob/main/.github/SECURITY.md)
  — how to report a vulnerability.
- [CSRF model](../expert/csrf.md)
