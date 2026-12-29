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

cesauth does not display a cookie consent banner. The decision
rests on the following analysis of EU regulations, which is the
strictest of the regulatory regimes the project targets:

- **ePrivacy Directive 2002/58/EC + 2009 amendment** ("Cookie Law")
  Article 5(3) requires user consent for "the storing of
  information, or the gaining of access to information already
  stored, in the terminal equipment of a subscriber or user".
- The same Article exempts cookies that are
  "**strictly necessary** for the provision of [an information
  society service] explicitly requested by the subscriber or user."
- **EDPB Guidelines 5/2020** §3.1.1 enumerates the recognized
  strictly-necessary categories. Among them: **authentication
  cookies**, **CSRF protection cookies**, and "**user interface
  customization**" cookies that are session-scoped and triggered
  by user action.

Mapping cesauth's cookies onto those categories:

- `_session` — authentication cookie. Exempt.
- `_pending`, `_totp`, `_totp_enroll`, `_login_next` — multi-step
  authentication continuation. Same exemption (the flow is the
  user-requested service, the cookie is the only practical way
  to maintain its state across HTTP requests).
- `-csrf` — CSRF protection cookie. Exempt by EDPB §3.1.1's
  named list.
- `cesauth_admin` — authentication cookie for operators. Exempt.
- `_flash` — falls under "user interface customization": user
  triggers a POST (e.g., disable TOTP), the next page must
  reflect the result, the cookie is the standard mechanism. The
  payload is a closed dictionary with no identity / tracking /
  analytics surface; it is short-lived (60 s); it cannot be
  used for cross-user correlation.

Independent supporting evidence: Rails (`flash`), Django
(`messages`), Flask (`flash()`), and similar mainstream
frameworks all treat their flash-message cookies as essential
without consent banners. cesauth's posture is consistent with
that established practice.

**GDPR Article 13 transparency** (the obligation to inform users about
data processing) is independent of the consent rule. This document
satisfies the transparency obligation by enumerating every
cookie, its purpose, and its lifetime.

## Cookies you add yourself

This page covers only what cesauth sets. If you add analytics,
advertising or embedded content to the same site, those cookies usually do
need consent, and collecting it is up to you. cesauth has no consent
feature. Its Content Security Policy blocks third-party scripts on its own
pages.

## Keeping this page correct

A release that adds a cookie, or changes its lifetime or attributes, must
update this table and say why the cookie is strictly necessary.
