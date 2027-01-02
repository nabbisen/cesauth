# Roadmap

What is open, in the order it is planned, and what will not be built.

- **Current release:** 0.112.0 (2026-12-30). The next one is 0.113.0.
- **What does not work today:**
  [Known limitations](docs/src/known-limitations.md).
- **What changed in each release:** [CHANGELOG.md](CHANGELOG.md).
- **How versions are chosen:**
  [Releasing](docs/src/expert/releasing.md#version-level). cesauth is at
  `0.x`: the public surface may change with every minor version. **1.0 has
  not been decided.** Only the owner can declare it.

The architect plans the order, and the owner authorizes each release. Items
that need a design have an RFC in [`rfcs/`](rfcs/README.md).

---

## Planned (0.x)

### Next minor releases

Each row is a short summary of at most 400 bytes; details belong in the RFC.
Version numbers after the next release are a plan, not a promise.

| Release | Level | Content |
|---|---|---|
| 0.113.0 | minor | **Finish the tenancy console** ([RFC 189](rfcs/accepted/189-finish-the-tenancy-console.md)). Links to forms open on the first click, the tenant page shows the tenant, lists are complete, the overview adds up, and no failed read looks like a fact. |
| 0.114.0 | minor | **Requirements that were lost** ([RFC 190](rfcs/accepted/190-requirements-the-code-does-not-meet.md)): roles reach into organizations and groups, a passkey needs a PIN or fingerprint, audit events name their request and are not lost silently, and a session lasts 24 hours by default. |
| after 0.114.0 | minor | **Ending access really ends it.** Deleting a user, suspending a tenant and retiring a key take effect at once; `allowed_scopes`, session limits and the end date of a role are enforced. See [Known limitations](docs/src/known-limitations.md). |
| after 0.114.0 | minor | **The remaining known limitations**: "Verify now" after retention, invitations and roles, subscriptions for new tenants (with the number per plan), `cesauth-migrate import`, and the status of the repair job. |
| RFC first | minor | **`ed25519-dalek` 2 → 3**, the real fix for RUSTSEC-2026-0620. It moves nine crates and reaches the audit chain, TOTP, PKCE and passkeys, so it needs its own test plan. |
| RFC first | — | **The changelog does two jobs.** About 40% of it is release evidence. Give that a tracked place of its own and keep `CHANGELOG.md` to what changed for users. |
| RFC 131 §0 | minor | **Cost, alerts, safety and config screens.** They exist but say "not implemented". Slices 3–6; the old templates go when a screen replaces them. |
| RFC 177 §4.4 | minor | **Adding a passkey in the browser.** The routes exist, but no page offers it. Decide the order of the sign-in choices at the same time. |
| any release | patch | **Account deletion requests: a database failure says "not pending".** Cancel and execute answer every error with 409. |
| any release | patch | **The tenant area's overview shows no plan** when the subscription is not active, although its limits still apply. |
| any release | patch | **Promoting a trial user has two gaps.** A failure to end the trial token is ignored, and a repeated request gets an error although the first one worked. |
| any release | patch | **Accepting and withdrawing an invitation at the same moment** can both succeed. The update should apply only to an open invitation. |
| any release | patch | **Send `cache-control: no-store` on `/api/v1`**, as all other private answers do, and check it for every route. |
| any release | patch | **Removing a membership that is not there** still writes an audit event, in both consoles and `/api/v1`. Say whether a row was removed, and record only what happened. |
| any release | patch | **Record a successful administrator sign-in.** Today only a failed one leaves an event. |
| RFC 131 R3 | minor | **Sign in without JavaScript.** `/` and `/login` need it today, against the rendering policy. |
| RFC first | minor | **Accessibility of all pages.** Only `/` and `/login` are tested. Link errors to their fields, move the focus to the first wrong one, and test the pages behind a sign-in. |
| owner decides | — | **A note about the sign-in cookie.** It outlives the browser session, which EU guidance does not exempt from consent. Options: end it with the browser, or a "remember me" choice. See [Cookies](docs/src/expert/cookies.md). |
| any release | patch | **Show the message after an action.** `/me/…` pages store one, also for a failure, and nothing displays it. |
| any release | minor | **Mail texts.** Say how long a code is valid and that it can be ignored. Give invitations their own text, with the tenant's name. |
| any release | minor | **Deleting one's own account takes one click.** Ask for the address to be typed, as the design says. |
| any release | patch | **Replace "spec §N" in code comments** with the rule. The numbers belong to papers nobody can read. Two comments are wrong: the head of `discovery.rs`, and `check_action` in `gate.rs`. |
| RFC 176 §6 | minor | **Text sizes and control heights** for older eyes. The colours were fixed in 0.92.6; there are no typography tokens yet. |
| RFC 185 | minor | **Translate the server-rendered pages.** Most files under `admin/`, `tenancy_console/` and `tenant_admin/` do not use the catalogue, and page titles are fixed text. |
| needs an RFC | minor | **Error texts from the API appear untranslated in the consoles.** Changing them changes the API, so decide the contract first. |
| RFC 166 §3 | patch | **Count what nothing calls**: services, views, routes. A first count on 2026-12-30 found about 60 functions and 9 audit kinds, among them five RFCs marked done. This check would have found them. |
| RFC 163 | patch | **The duplicate-route test misses routes** written with a space before the bracket. Fix the search and make it fail when it finds nothing. |
| RFC 171 Q2 | patch | **Compare the in-memory adapter with D1** on every documented error. They have disagreed before, and all tests were green. |
| RFC 183 | patch | **Try Kani on the two TOTP obligations**, nothing more. Either result removes `verification/` and its check in `drift-scan.sh`. |
| RFC 152 half D | patch | **Eighteen admin routes rest on `SameSite=Strict` alone** for CSRF: they also accept the admin cookie. |
| any release | patch | **Check that no CORS header is ever sent.** Four routes rely on that for CSRF protection, and nothing guards it. |
| any release | patch | **Check the audit column of `route-contracts.md`** against the handlers. It was corrected by hand on 2026-12-29 and can drift again. |
| any release | patch | **Find CSRF mechanisms that no route uses any more** in `route-contracts-check.sh`, as is done for the exemption lists. |
| any release | patch | **Deny unused code in `core` and `frontend`**, as `backend` does for imports. The compiler prints about a dozen warnings on every build. |
| any release | patch | **Is Rust 1.85 a promise?** Nothing builds with it, and one crate's dependencies need 1.89. Test it in CI or remove the declaration. |
| any release | patch | **Cache the browser test's system packages.** Every run downloads them, and an unreachable mirror has blocked a release. Keep the fonts; the layout tests need them. |
| any release | patch | **Give the browser app a size budget** and find out what makes it grow. Only the Worker has one today. |
| any release | patch | **Install `worker-build` with `--locked`**, like Trunk, and put the version in one place. |
| any release | patch | **Share the route constants** between backend and frontend, so that a link cannot point to a route that does not exist. |
| any release | patch | **Shared page frame for the consoles.** The component exists but no screen uses it, and six of its links have no route yet. |
| any release | patch | **Clean up the wording of the catalogue**: two words for "Status", three forms of "back", three names for the audit-chain screen, two keys named after a single use. |
| any release | patch | **"No permission" should not say "sign in again".** The audit screen gives the same message for 401 and 403. |
| any release | patch | **The catalogue test has its own list of keys.** A key added to the enum but not to that list is not tested. |
| any release | patch | **One function for the language tag**: `locale_str` repeats `Locale::bcp47`. |
| any release | minor | **Ask for a reason when an audit alarm is acknowledged**, and record it. |
| any release | patch | **`admin_session_revoked` stores a session id as its subject.** Everywhere else the subject is a user. Decide which field it belongs in. |
| owner decides | — | **Who may start "Verify now"?** Today every role, but the similar check of the storage buckets needs `security`. Recommended: leave it, because it changes nothing. |
| trigger | — | **Publishing `cesauth-core`.** The conditions are in [Releasing](docs/src/expert/releasing.md#publishing-to-cratesio). Add a check that `publish = false` and "may change between minor versions" go together. |

### Assurance RFCs

These are proposed and wait for a decision. RFCs 116 to 118 are done.
[ADR-020](docs/src/expert/adr/020-security-assurance-posture.md) explains the
approach, and
[ADR-019](docs/src/expert/adr/019-formal-verification-position.md) the
position on formal verification.

| RFC | Content | Needs |
|---|---|---|
| [119](rfcs/proposed/119-tenant-scoped-repository-apis.md) | Every query for tenant data names its tenant | — |
| [120](rfcs/proposed/120-authz-core-sealing-and-property-tests.md) | Permissions cannot be invented, and refusing is the default | — |
| [121](rfcs/proposed/121-security-state-machine-testing.md) | Random sequences of operations on sessions and challenges | — |
| [122](rfcs/proposed/122-fuzzing-untrusted-input-boundaries.md) | More fuzzing targets | — |
| [123](rfcs/proposed/123-audit-event-completeness.md) | Every privileged operation writes an audit event | — |
| [124](rfcs/proposed/124-formal-methods-pilot.md) | A small TLA+ trial on refresh-token families | 120 |

Smaller proposals: [110a](rfcs/proposed/110a-rate-limit-summary.md) shows rate
limits in the console, [112](rfcs/proposed/112-worker-auth-macro-batch-migration.md)
removes repetition in the admin handlers, and
[144](rfcs/proposed/144-introspection-reveals-family-existence.md) closes a
small leak in introspection.
[RFC 133](rfcs/accepted/133-build-reproducibility.md), a reproducible build,
has a second half that is not scheduled.

### Later

Not scheduled. They need demand or a design first.

**Signing in**

- **Which tenant does a user belong to?** Addresses are unique per tenant,
  but signing in looks an address up without a tenant.
- Autofill of passkeys (`mediation: "conditional"`).
- `prompt=consent` with a consent page, and `prompt=select_account`.
- Users choosing their language, instead of the browser's setting
  ([ADR-013](docs/src/expert/adr/013-i18n.md)). When a deployment needs it.
- Checking the make of a passkey (FIDO attestation), and FIDO certification.
- Signing in through another identity provider.
- Tokens for service accounts (`client_credentials`). The account type exists,
  but nothing can use it.

**Tenants**

- Settings per tenant: allowed sign-in methods, a required second factor,
  the idle timeout, the default language, name and look.
- Plans that switch features, limit users and set the audit retention, and an
  effect when a trial or subscription ends.
- Suspending and restoring a user; renaming a tenant in the console.
- Refusing roles for trial users.

**OAuth**

- Device authorization (RFC 8628), for command-line tools and televisions.
- Pushed authorization requests (RFC 9126) and request objects.
- Dynamic client registration (RFC 7591).
- A lockout per client for wrong secrets, if logs show such attempts.

**Operations**

- Counters for requests and Turnstile. The cost screen would read them, but
  nothing writes them.
- Metrics about sign-ins and tokens, through Logpush or Cloudflare Analytics
  Engine.
- Rate limits based on real use.
- Audit: scope and result as columns, before and after values, a view for
  users of their own events ([ADR-010](docs/src/expert/adr/010-audit-log-hash-chain.md)).
- Telling a user about a new device or a reused refresh token
  ([ADR-011](docs/src/expert/adr/011-refresh-token-reuse-hardening.md)).
- Removing old rows from `user_sessions`, which only grows
  ([ADR-012](docs/src/expert/adr/012-sessions.md)).
- API: a message next to the error code, page by page lists in `/api/v1`, and
  a limit for the size of requests.
- `cesauth-migrate`: continue after an interruption, and talk to Cloudflare
  without wrangler.

---

## Shipped

| Area | Releases | Details |
|---|---|---|
| Workspace, database, OIDC, passkeys, magic link | 0.1 – 0.5 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Tenants, admin consoles, trial users, export tool | 0.6 – 0.22 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Security headers, CSRF review, TOTP | 0.23 – 0.30 | [archive](docs/changelog-archive/CHANGELOG-0.1-to-0.30.md) |
| Audit hash chain, refresh-token reuse, sessions, languages | 0.31 – 0.40 | [archive](docs/changelog-archive/CHANGELOG-0.31-to-0.40.md) |
| Revocation, introspection, audit retention | 0.41 – 0.50 | [archive](docs/changelog-archive/CHANGELOG-0.41-to-0.49.md) |
| Mail delivery, ID tokens, CSP nonces, fuzzing | 0.50 – 0.59 | [archive](docs/changelog-archive/CHANGELOG-0.50-to-0.59.md) |
| Audit viewer, safety controls, one route catalogue | 0.60 – 0.79 | [archive](docs/changelog-archive/CHANGELOG-0.70-to-0.79.md) |
| Browser app, type safety, client checks at `/token` | 0.80 – 0.84 | [archive](docs/changelog-archive/CHANGELOG-0.80-to-0.84.md) |
| Client registration API, account deletion, invitations | 0.85 – 0.88 | [archive](docs/changelog-archive/CHANGELOG-0.85-to-0.87.md) |
| CSRF on all admin forms, gates with real sign-ins | 0.89 – 0.92 | [archive](docs/changelog-archive/CHANGELOG-0.92-to-0.92.md) |
| Audit screens, two languages in the operator console | 0.93 – 0.106 | [archive](docs/changelog-archive/CHANGELOG-0.102-to-0.106.md) |
| Audit columns checked against the chain, tenant list, export | 0.107 – 0.111 | [CHANGELOG](CHANGELOG.md) |

The [archive](docs/changelog-archive/README.md) also holds earlier versions of this file, with
the reasoning behind each decision.

---

## Explicitly out of scope

If you need one of these, cesauth is the wrong choice.

- **Passwords**, and everything that comes with them.
- **SAML, WS-Federation, OAuth 1.0**, in either direction.
- **LDAP.** cesauth is the source of identities, not a view of another
  directory.
- **Implicit and hybrid flow.** OAuth 2.1 removes them for good reasons.
- **Containers or other clouds.** cesauth needs Workers, Durable Objects and
  D1.
- **A Prometheus `/metrics` endpoint.** A Worker has many short-lived
  instances, and each would report only its own numbers.
- **A general key-value interface.** See
  [Storage](docs/src/expert/storage.md).

---

## How to propose changes

Open an issue that describes what you need it for. See
[Contributing](.github/CONTRIBUTING.md).
