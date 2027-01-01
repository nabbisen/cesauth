# cesauth

> A headless-first identity service for Cloudflare Workers, written in Rust.

cesauth signs users in and tells your applications who they are. It speaks
OpenID Connect, and users sign in with a passkey or a code sent by mail.
There are no passwords.

The name comes from **caesium (Cs)**, the element that defines the second.

## Before you decide

- **It is in development and not finished.** Some functions do not work yet.
  [Known limitations](./known-limitations.md) lists them. It has not been
  audited by an independent party.
- **It runs only on Cloudflare**, on the paid Workers plan. Please read the
  [terms of use](https://github.com/nabbisen/cesauth/blob/main/TERMS_OF_USE.md).
- **Details can change between minor versions**: addresses, settings, the
  database. The
  [changelog](https://github.com/nabbisen/cesauth/blob/main/CHANGELOG.md)
  announces it.

The pages describe the newest code on `main`, which can be ahead of the last
release. What cesauth *must* do, and where it does not do it yet, is in
[Requirements](./expert/requirements.md). Did you find a mistake? Please open
an issue.

## Where to start

| You want to | Start with |
|---|---|
| Try it on your computer | [Prerequisites](./beginner/prerequisites.md) |
| Connect your application | [Integrating an application](./integrating.md) |
| Put it on a server | [Deploying to production](./deployment/production.md) |
| Run it day to day | [Runbook](./deployment/runbook.md), [Admin operations](./expert/admin-operations.md) |
| Judge its security | [Security model](./expert/security.md) |
| Understand or change the code | [Architecture](./expert/architecture.md), [Contributing](./expert/contributing.md) |
| Look up a word | [Glossary](./appendix/glossary.md) |

## Principles

1. **Small.** No passwords, no SAML, no LDAP.
2. **Once means once.** Codes, sessions and refresh tokens are kept where
   two requests cannot use the same one.
3. **Passkeys first.** Mailed codes are the fallback. Today every user starts
   with a mailed code, because no page adds a passkey yet.
4. **Few dependencies.**
5. **Less is more.** A page shows what its task needs, and works with a
   keyboard and a screen reader. See
   [Interface principles](./expert/interface-principles.md).
6. **Sensitive changes are recorded** in an audit log in which later changes
   can be noticed. [Not every gap is closed](./known-limitations.md#operations).
