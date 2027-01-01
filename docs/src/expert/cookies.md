# Cookies

cesauth sets the cookies below and no others. All of them are strictly
necessary, so cesauth shows no consent banner; the reasoning is under
[Legal posture](#legal-posture-gdpr--eprivacy). It sets no tracking or
analytics cookies.

## Inventory

Every cookie uses the `__Host-` prefix, which forces `Secure`, `Path=/` and
no `Domain`. Every cookie is `HttpOnly`.

| Cookie | Purpose | Lifetime | SameSite | Set by |
|---|---|---|---|---|
| `__Host-cesauth_session` | The signed-in user. Signed; see [Sessions](./sessions.md). | `SESSION_TTL_SECS`, 7 days by default | `Lax` | A completed sign-in |
| `__Host-cesauth_pending` | Continues an application's request after sign-in. A random handle. | `PENDING_AUTHORIZE_TTL_SECS`, 10 minutes by default | `Lax` | `GET /authorize` when the user must sign in |
| `__Host-cesauth-csrf` | [CSRF token](./csrf.md) | Until the browser closes | `Strict` | Pages with a form, and `.json` endpoints that serve one |
| `__Host-cesauth_totp` | Continues a sign-in that needs an authenticator code. A random handle. | 5 minutes | `Strict` | A magic-link sign-in by a user with an authenticator app |
| `__Host-cesauth_totp_enroll` | Remembers which enrolment is being confirmed | 15 minutes | `Strict` | `GET /me/security/totp/enroll` |
| `__Host-cesauth_flash` | Shows one message after a redirect. Signed; holds a message key, never text. | 60 seconds | `Lax` | Sign-out, session and authenticator changes |
| `__Host-cesauth_admin` | The administrator's token, for the console | 12 hours | `Strict` | `POST /admin/login` |
| `__Host-cesauth_login_next` | Where to go after sign-in. Base64url path, limited to `/` and `/me/…`. | 5 minutes | `Lax` | Nothing today. The code reads it, but no page sets it. |

The CSRF cookie is the only one with a hyphen after `cesauth`. Watch for
this in scripts.

## Why `Lax` or `Strict`

`Strict` cookies are not sent when the user arrives from another site. That
is right for everything that happens only inside cesauth.

The session and pending cookies must be `Lax`: an application sends the user
to `/authorize`, which is a cross-site navigation, and a `Strict` cookie
would be missing. The flash and login-next cookies may be needed after the
same kind of redirect, and authorise nothing.

## Legal posture (GDPR / ePrivacy)

This is information for operators, not legal advice. cesauth shows no cookie
banner and no notice. **Whether that is enough for your users is for you to
decide.**

In the EU, Article 5(3) of the ePrivacy Directive (2002/58/EC) asks for
consent before something is stored in a browser, unless it is strictly
necessary for a service the user explicitly asked for. What that covers is
explained in
[Opinion 04/2012](https://ec.europa.eu/justice/article-29/documentation/opinion-recommendation/files/2012/wp194_en.pdf)
of the former Article 29 Working Party:

| Cookies | What the opinion says |
|---|---|
| `_pending`, `_totp`, `_totp_enroll`, `_login_next` and `_flash` | State that the user's own action needs, for minutes. That is close to its exempt "user input" cookies. |
| `-csrf` | Protects the sign-in the user asked for, until the browser closes. Close to its exempt "user centric security" cookies. |
| `_session`, `_admin` | Sign-in cookies are exempt **for the duration of a browser session**. Persistent ones, which survive closing the browser, are **not** (section 3.2). |

**The session and admin cookies are persistent**: both have a fixed lifetime.
The opinion suggests a short note beside the sign-in form, such as "remember
me (uses cookies)". cesauth's sign-in page has none and cannot be given one
by configuration. A shorter `SESSION_TTL_SECS` shortens the time but does not
change the kind of cookie.

Telling users how their data is processed (Article 13 of the GDPR) is a
separate duty, and yours. The inventory above can help you to write that
text. It does not replace it: cesauth also stores addresses, IP addresses and
browser names, for example in the [audit log](./audit-log-hash-chain.md).

## Cookies you add yourself

This page covers only what cesauth sets. If you add analytics,
advertising or embedded content to the same site, those cookies usually do
need consent, and collecting it is up to you. cesauth has no consent
feature. Its Content Security Policy blocks third-party scripts on its own
pages.

## Keeping this page correct

A release that adds a cookie, or changes its lifetime or attributes, must
update this table, and check the cookie against the section above.
