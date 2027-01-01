# cesauth

> Headless-first IDaaS on Cloudflare Workers, written in Rust.
>
> The name comes from **caesium (Cs)** — the element whose atomic
> oscillation defines the SI second. cesauth aspires to the same
> precision in authentication and authorization.

![Status](https://img.shields.io/badge/status-unstable-red)
[![Version](https://img.shields.io/github/v/tag/nabbisen/cesauth?sort=semver&label=version)](https://github.com/nabbisen/cesauth/blob/main/CHANGELOG.md)
[![License](https://img.shields.io/github/license/nabbisen/cesauth)](https://github.com/nabbisen/cesauth/blob/main/LICENSE)

cesauth is a server that you deploy from this repository. It is not a library:
the `cesauth` crate on crates.io is an empty placeholder
([why](docs/src/expert/releasing.md#publishing-to-cratesio)).

cesauth signs users in with passkeys or mailed codes, and tells your
applications who they are through OpenID Connect. There are no passwords.

> **In development.** Some functions do not work yet, and some affect every
> application. Read **[Known limitations](docs/src/known-limitations.md)**
> before you plan with it.

## Principles

- **Small.** No passwords, no SAML, no LDAP. Consoles exist for operators and
  for each tenant's administrators.
- **Once means once.** Codes, sessions and refresh tokens live in Durable
  Objects, where two requests cannot use the same one.
- **Passkeys first.** Mailed codes are the fallback. Today every user starts
  with a mailed code, because no page adds a passkey yet.
- **Few dependencies**, all of which run on Workers.
- **Less is more.** A page shows what its task needs, and is made for keyboard
  and screen reader too.
- **Sensitive changes are recorded** in a hash-chained audit log.

## Try it on your computer

You need Rust (`rustup`), Node.js, `make` and Trunk, but no Cloudflare
account:

```sh
git clone https://github.com/nabbisen/cesauth.git && cd cesauth
npm ci
cargo install trunk --version 0.21.14 --locked
```

Then follow **[First local run](docs/src/beginner/first-local-run.md)**,
which creates the keys and the database, and
[Your first OIDC flow](docs/src/beginner/first-oidc-flow.md).

## Deploy it

Follow **[Deploying to production](docs/src/deployment/production.md)** from
top to bottom. cesauth needs the paid Workers plan.

## Documentation

The documentation is a book in [`docs/`](docs/src/SUMMARY.md):

| You want to | Read |
|---|---|
| Connect an application | [Integrating an application](docs/src/integrating.md) |
| Look up an address or an error | [Endpoints](docs/src/appendix/endpoints.md), [Error codes](docs/src/appendix/error-codes.md) |
| Run it day to day | [Runbook](docs/src/deployment/runbook.md), [Admin operations](docs/src/expert/admin-operations.md) |
| Judge its security | [Security model](docs/src/expert/security.md) |
| Understand the code | [Architecture](docs/src/expert/architecture.md) |

To read it in a browser:

```sh
cargo install mdbook --version 0.5.4 --locked
mdbook serve docs        # http://localhost:3000
```

## Project

- [ROADMAP.md](ROADMAP.md): what is planned and what is out of scope
- [CHANGELOG.md](CHANGELOG.md): what changed in each release
- [Contributing](.github/CONTRIBUTING.md)
- [Security policy](.github/SECURITY.md): please do not report weaknesses in
  public issues
- [Terms of use](TERMS_OF_USE.md): conditions that come with Cloudflare
- [License](LICENSE): Apache 2.0

The public surface (endpoints, `wrangler.toml` variable names, secret names,
D1 schema, `core::ports` traits) may change between minor versions. The
changelog says when it does.
