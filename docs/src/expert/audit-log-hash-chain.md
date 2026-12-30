# Audit log

Every sign-in, token, administrator action and tenant change is written to
the D1 table `audit_events`. The rows are linked by hashes, so a later
change to them can be detected. The reasoning is in
[ADR-010](./adr/010-audit-log-hash-chain.md).

## What a row holds

| Column | Content |
|---|---|
| `seq` | Position in the chain, without gaps when written |
| `id` | Random unique id |
| `ts` | Unix seconds |
| `kind` | What happened, for example `token_issued` |
| `subject` | Whom or what it happened to |
| `actor` | Who did it, if someone else: an admin token id or user id. Empty before 0.103.0. |
| `client_id` | The application |
| `ip`, `user_agent` | Always empty |
| `reason` | Details; for many kinds, JSON |
| `request_id` | Meant to name the request. **Always empty today**; see [Known limitations](../known-limitations.md#operations). |
| `payload` | All of the above as one JSON document. This is what is hashed. |
| `payload_hash`, `previous_hash`, `chain_hash` | The chain |
| `created_at` | When the row was written |

The full list of kinds is `EventKind` in `crates/backend/src/audit.rs`.
Which route writes which kind is in [Route contracts](./route-contracts.md).

Codes, tokens and keys are never written. **Email addresses are**, in some
rows, so treat exports as personal data.

## Reading it

**In the console:** `/admin/console/audit`. Filter by person affected, by
administrator, by kind and by date. The export button writes CSV or JSON
Lines, up to 10,000 rows by default (`AUDIT_EXPORT_MAX_ROWS`). A shortened
export has `-TRUNCATED` in its file name.

**With SQL:**

```sh
# The last ten events
wrangler d1 execute cesauth --remote --command \
  "SELECT seq, datetime(ts,'unixepoch') AS at, kind, subject, actor
   FROM audit_events ORDER BY seq DESC LIMIT 10;"

# Everything about one user in the last day
wrangler d1 execute cesauth --remote --command \
  "SELECT seq, datetime(ts,'unixepoch') AS at, kind, reason FROM audit_events
   WHERE subject = 'USER_ID' AND ts > unixepoch('now','-1 day') ORDER BY seq;"
```

[Observability](../deployment/observability.md) has queries for alerts.

## Kinds worth knowing

| Kind | Meaning |
|---|---|
| `webauthn_verified`, `magic_link_verified` | A user signed in |
| `auth_failed` | A passkey sign-in, or a code exchange at `/token`, failed |
| `mfa_enrolled`, `mfa_disabled` | An authenticator app was added; all were removed |
| `mfa_verified`, `mfa_failed`, `mfa_locked_out` | A code was right; wrong; wrong five times |
| `mfa_recovery_code_used` | A recovery code was used instead |
| `refresh_token_reuse_detected` | A retired refresh token came back. **Possible theft.** |
| `admin_login_failed` | An admin token was missing, unknown or disabled |
| `admin_token_created`, `role_granted` | Someone gained rights |

An administrator who is refused because their role is too low leaves **no**
row.

These kinds exist in the code but are never written: `auth_succeeded`,
`session_created`, `session_started`, `session_expired`,
`session_revoked_by_admin`, `webauthn_failed`, `introspection_row_missing`,
`operation_previewed` and `operation_applied`. Do not build alerts on them.

## What can be missing

- **A failed write.** The request goes on, and the event is lost. In
  most cases, such as an unreachable database, **nothing is logged either**.
  The chain stays valid.
- **Old rows.** A daily task deletes rows older than `AUDIT_RETENTION_DAYS`,
  365 by default. It keeps the first row, and everything newer than 100 rows
  before the last verified one. `"0"` keeps everything.

## The chain

```text
chain_hash = SHA-256( previous_hash : payload_hash : seq : ts : kind : id )
```

`previous_hash` is the `chain_hash` of the row before. The first row has
`kind = 'ChainGenesis'` and hashes of 64 zeros. Changing, removing or moving
a row breaks the chain at that point.

The columns `subject`, `actor`, `client_id`, `ip`, `user_agent`, `reason`
and `request_id` are copies of what is in `payload`, and are not hashed
themselves. The check compares them with `payload` and reports a difference
separately, as a *column divergence*.

A **checkpoint** in KV remembers the last verified row and its hash. Someone
who rewrites the entire chain in D1 would also have to change KV.

| The chain shows | The chain does not show |
|---|---|
| A changed, removed or moved row | Events that were never written |
| A changed column | Rows added at the end by someone who can write to D1 |
| A rewritten history, through the checkpoint | Changes by someone who can write to both D1 and KV |

## When it is checked

| Check | When | Walks | Who |
|---|---|---|---|
| Daily | 04:00 UTC | Rows since the checkpoint | Automatic |
| "Verify now" | Button on `/admin/console/audit/chain` | Everything | Any admin role |

> **Do not press "Verify now" after retention has deleted rows.** It starts
> at the first row, meets the gap, and reports tampering that did not
> happen. See [Known limitations](../known-limitations.md#operations).

The page shows the length of the chain, the last result and the checkpoint.

## When the check fails

The page shows an alarm, and the log has a line with
`audit chain TAMPER DETECTED`. **The alarm stays until someone acknowledges
it**, even if a later check finds nothing wrong. While it stands, the
checkpoint does not move, and new events are still written.

A later clean check during a standing alarm is shown on the page too. That
is a serious sign: it can mean that someone changed the history and then
repaired the hashes.

**1. Rule out the harmless causes.**

| Cause | How to recognise it |
|---|---|
| "Verify now" after retention deleted rows | The query below returns the `seq` named in the alarm, and that row is about as old as your retention period |
| The database was restored | The alarm started right after. See [Backup and restore](../deployment/backup-restore.md#expect-an-audit-alarm). |

```sh
wrangler d1 execute cesauth --remote --command \
  "SELECT seq, datetime(ts,'unixepoch') AS at FROM audit_events
   WHERE seq > 1 ORDER BY seq LIMIT 1;"
```

**2. Otherwise, treat it as an incident.** Save the evidence before you
change anything:

```sh
wrangler d1 export cesauth --remote --output "evidence-$(date +%F).sql"
wrangler kv key get --binding CACHE --remote chain:checkpoint
wrangler kv key get --binding CACHE --remote chain:last_result
wrangler d1 execute cesauth --remote --command \
  "SELECT * FROM audit_events WHERE seq BETWEEN N-1 AND N+1;"
```

Recompute the hashes of row N with the formula above.

| Result | Meaning |
|---|---|
| SHA-256 of `payload` differs from `payload_hash` | The content of this row was changed |
| `chain_hash` differs from the formula | `seq`, `ts`, `kind`, `id` or a hash was changed |
| Both are right, but `previous_hash` differs from the row before | A row was removed or replaced |
| Everything is right | The history before the checkpoint was rewritten |
| Only a column differs from `payload` | Someone edited that column. `payload` holds the original. |

Then find out who could write to the database: check the Cloudflare account's
audit log and API tokens, and continue with
[The Cloudflare account was compromised](../deployment/disaster-recovery.md#the-cloudflare-account-was-compromised).

**3. Acknowledge.** The button is on the same page and needs the role
Security, Operations or Super. It means "a person has looked at this", not
"this is fine", and is itself recorded. The chain and the column
divergences are acknowledged separately. If the next daily check is clean,
the page returns to normal.

Never write to the `chain:*` keys by hand. It would hide a real alarm.
