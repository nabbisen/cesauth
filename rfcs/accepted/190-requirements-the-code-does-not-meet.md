# RFC 190 — Three requirements the code does not meet

**Status.** Accepted by the owner, 2026-12-30, with 24 hours as the default
session lifetime (§5).
**Tier.** P1. **Size.** Medium, in four independent slices.
**Release.** Planned for 0.114.0, minor. No migration.
**Measured at.** `21d3d17`.

## 1. Why

The documentation was rewritten in December from the code. Where the code
was wrong, the documentation described the mistake as if it were the design.
A comparison with the original requirements found many gaps; all are listed
in [Requirements](../../docs/src/expert/requirements.md). This RFC takes the
three that concern security or evidence and were in no plan:

| | Requirement | Today |
|---|---|---|
| A | A role covers its scope and everything inside it | Only `system` reaches down. All 18 permission checks ask about the tenant, so an organization administrator can do nothing. |
| B | No second code after a passkey, because the device verified the user | The device is asked politely (`preferred`), and its answer is not checked |
| C | Every audit event names its request, and none is lost silently | `request_id` is never set, in the audit log or in the operational log. Most failed writes leave no trace. |

A comment in `scope_covers` says that callers walk up from an organization to
its tenant. No caller does. RFCs 015 and 036 and ADR-018 are marked done, but
the function that sets the request id has no caller.

## 2. Slice A: roles reach down

1. A question names the whole path, not only the last id:
   `Organization { tenant_id, organization_id }`,
   `Group { tenant_id, organization_id: Option, group_id }`,
   `User { tenant_id, user_id }`.
2. `scope_covers` stays pure and reads nothing:

   | Role given for | Covers |
   |---|---|
   | system | everything |
   | tenant | everything with the same `tenant_id` |
   | organization | that organization and the groups in it |
   | group | that group |
   | user | that user |

3. The path comes from the row the handler has already loaded and compared
   with the tenant, never from the request.
4. Handlers ask about what they change. Changing an organization or its
   members, or creating a group in it, asks about the organization. Changing
   a group or its members asks about the group. The rest still asks about
   the tenant. Buttons use the same question as the form behind them.
5. An organization administrator finds their organization by clicking. A
   list shows only what the person may read.

**A deliberate difference.** The first requirements also put users inside an
organization. A user can be in several, so an administrator of one would gain
rights over an account that others share. An organization's administrator
manages membership, not accounts.

**Risk: stored assignments begin to work.** Someone given
`role-organization-admin` long ago gains rights with the upgrade. The
changelog has the query that lists such assignments and says to run it first.

**Not included.** Giving roles still needs a role for the tenant.

## 3. Slice B: the device must verify the user

1. Ask for `userVerification: "required"` when registering and signing in.
2. Refuse both if the flag in the signed answer is missing. The request alone
   proves nothing, because the browser can change it.
3. A new `kind` for this error, with a text that says what to do: set up a
   PIN or fingerprint on the device, or sign in by email.

Affected are people whose security key has neither PIN nor fingerprint. No
page adds passkeys yet, so there should be few. **This slice therefore comes
before the page of RFC 177 §4.4.**

Rejected: accept such a key and then ask for the authenticator code. It adds
a third way to sign in, and does nothing for users without that app.

## 4. Slice C: evidence that can be followed

1. One request context, created once per request in `lib.rs` from `cf-ray`,
   or a random `local-…` id. It is passed on as router data. **Never in a
   global:** one Worker instance serves several requests at the same time.
2. The log and both `write_owned` functions take it. Daily tasks pass their
   own id, so that all lines of one run belong together. A caller cannot
   leave it out: it is a parameter, not an option with a default.
3. When an audit row cannot be written, `audit::write` logs one error line:
   the kind and the event id, no personal data, and a category that is not
   hidden by default. The request still goes on, as ADR-010 decided.
4. `ip` and `user_agent` stay empty. No requirement asks for them, and they
   are personal data. The documentation says so.

## 5. Slice D: a session lasts 24 hours by default

The requirements said 8 hours. ADR-012 and the code say 7 days, and no
record explains the difference. The 8 hours were attributed to NIST SP
800-63B, but the
[current edition](https://pages.nist.gov/800-63-4/sp800-63b/aal) names other
values: about 24 hours at level AAL2, and 30 days at AAL1.

**Decided by the owner on 2026-12-30: 24 hours**, still changeable with
`SESSION_TTL_SECS`. One session opens every connected application, so 7 days
is long; 8 hours would make people sign in twice on a long day.

1. The default in `config.rs` becomes 86400. A deployment that sets the
   variable keeps its value.
2. **Sessions that exist at the upgrade.** `/me/…` pages compare the age with
   the current setting, so older sessions end there at once. `/authorize`
   uses the date in the cookie, up to 7 days. It must apply the current
   setting too, or the change is only half true for a week.
3. The changelog says that users sign in more often, and how to keep 7 days.
4. In the same commit, every page that names the 7 days: `sessions.md`,
   `cookies.md`, `oidc-tokens.md`, `secrets.md`, `runbook.md`.

The idle limit at `/authorize` is a separate item in `ROADMAP.md`.

## 6. Tests

Written from this text, and each shown failing without its change:

- **A.** A table of every kind of role against every kind of question, with a
  second tenant and a second organization. Then with real requests: an
  organization administrator changes their own organization (allowed), another
  one in the same tenant (403), and one in another tenant (as today). A
  tenant administrator can still do everything they could.
- **B.** An answer without the flag is refused at both steps, and one with it
  is accepted. The options say `required`.
- **C.** One request that writes a log line and an audit row gives both the
  same id; two requests give different ones. With a store that fails, the
  line appears for each kind of failure, and the user's request succeeds.
- **D.** Without the variable, the limit is 24 hours. A session of 23 hours
  works and one of 25 hours does not, on `/me/…` and at `/authorize`, also
  with a cookie that is dated 7 days ahead.

## 7. Not in this RFC

The other gaps are in the table of requirements and, where planned, in
`ROADMAP.md`.
