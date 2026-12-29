# Security review schedule

When cesauth is reviewed for security, and what a review produces. The
findings are in separate files, such as
[Security review 2026-Q4](./security-review-2026-q4.md).

| Review | When | Result |
|---|---|---|
| **Per release** | Every release | One line in the changelog; findings go to the current quarter's file |
| **Full review** | See [below](#full-review) | A review file |

## Per release

1. **Look at the paths.** The release is in scope if it changes any of:

   ```text
   crates/core/src/{jwt,totp,webauthn,oidc,authz,session,audit,service,magic_link}
   crates/backend/src/{csrf.rs,post_auth.rs,audit.rs}
   crates/backend/src/routes/{oidc,me,magic_link,admin,webauthn,api_v1}
   migrations/
   ```

2. **Decide whether it matters.** The paths only raise the question. What
   counts is whether the change touches authentication logic, a flow of data,
   or an outside service. For example, 0.99.0 changed eight files under
   `routes/admin`, all of them only a change of type for the language.

3. **Write the answer in the changelog, also when it is "no".** Say what was
   looked at and why it is or is not relevant. Without that line, nobody can
   tell a "no" from a question that was never asked. If it is relevant, add a
   finding to the file of the current quarter.

A full review for every release would not be kept up, so the
per-release answer is one line on purpose.

## Full review

A full review is made:

- before a major release;
- before a large change to authentication, tokens, sessions or the audit log;
- when a new kind of attack becomes known, for example against OIDC,
  WebAuthn or a dependency.

The next one is due before 1.0 or in the fourth quarter of 2027, whichever
comes first.

### Always covered

| Topic | Protection to confirm |
|---|---|
| Open redirect | `redirect_uri` must match exactly |
| JWT algorithm confusion | Only EdDSA; the signature is checked before the claims |
| Access across tenants | Checks in admin and API routes; audience check at introspection |
| Subdomain takeover | Values of `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGIN` |
| PKCE | Always required; compared in constant time |
| Cookies | `__Host-`, `Secure`, `HttpOnly` where possible; `SameSite=Strict` for CSRF and admin, `Lax` for the session |
| Timing | Constant-time comparison of secrets and codes |
| Open registration | Rate limits on trial accounts; an address must be confirmed |

Add topics as cesauth grows.

### The review file

Create `docs/src/expert/security-review-<year>-q<quarter>.md` and add it to
`SUMMARY.md`:

```markdown
# Security review <year>-Q<quarter>

**Reviewer**: … **Date**: YYYY-MM-DD
**Scope**: crates and modules looked at
**Method**: reading, tests, probing

## Findings

### F-1: <title>

**Severity**: Critical / High / Medium / Low / Informational
**Surface**: route, module or data path
**Description**: …
**Disposition**: Fixed in X.Y.Z / Tracked in ROADMAP / Accepted because …

## Looked at, nothing found

## Left for the next review, and why
```

A weakness that can be exploited is reported privately first, as
[SECURITY.md](https://github.com/nabbisen/cesauth/blob/main/.github/SECURITY.md)
describes, and written here once it is fixed.

Where a finding can be turned into a test or a pattern in
`scripts/drift-scan.sh`, do that, so that it cannot return unnoticed.

## See also

- [Security model](./security.md)
- [ADR-007](./adr/007-security-response-headers.md): security headers
- [ADR-020](./adr/020-security-assurance-posture.md): how much assurance each
  part needs
