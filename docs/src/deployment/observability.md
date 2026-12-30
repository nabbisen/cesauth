# Observability

There are three places to look:

| Source | Answers | Kept for |
|---|---|---|
| Worker logs | Is something failing right now? | Only while you watch, unless you store them |
| Audit log | Who did what, to whom, and when? | 365 days by default |
| Cloudflare analytics | How much traffic, and how many errors? | Set by Cloudflare |

To see when each daily task last ran, see
[Cron Triggers](./cron-triggers.md#checking-that-it-ran). cesauth has no
metrics endpoint and sends nothing to a SIEM by itself.

## Logs

Each line is one JSON object:

| Field | Meaning |
|---|---|
| `ts` | Unix seconds |
| `level` | `trace`, `debug`, `info`, `warn`, `error` |
| `category` | `http`, `auth`, `session`, `rate_limit`, `storage`, `crypto`, `config`, `dev`, `magic` |
| `msg` | Text |
| `subject` | A user, client or session id, when there is one |
| `request_id` | Meant to identify the request. **Never written today.** |

`LOG_LEVEL` sets the lowest level that is written. **`auth`, `session`,
`crypto` and `magic` lines are dropped** unless `LOG_EMIT_SENSITIVE = "1"`,
because they can contain user ids and addresses. In a normal production
setup, look for sign-in problems in the audit log, not here.

A few messages, such as the audit-chain alarm, are plain text and not JSON.

### Watching live

```sh
wrangler tail --format=pretty
wrangler tail --format=json --status=error
```

In the JSON form, cesauth's line is a string inside `logs[].message[]`.
This extracts it:

```sh
wrangler tail --format=json \
  | jq -c '.logs[]?.message[]? | strings | fromjson? | select(.level == "error")'
```

### Keeping logs

`tail` shows only what happens while it runs. For production, turn on
Workers Logs or Logpush in the Cloudflare dashboard **before** you need it.
You cannot recover what was not stored.

## The audit log

Security events are rows in the D1 table `audit_events`. Each row is
chained to the previous one by a hash, so that later changes can be
detected; see [Audit log hash chain](../expert/audit-log-hash-chain.md).

Read it in the console at `/admin/console/audit`, which has filters and an
export, or with SQL. The main columns:

| Column | Meaning |
|---|---|
| `seq` | Order of the rows |
| `ts` | Unix seconds |
| `kind` | What happened, such as `token_issued` |
| `subject` | Who or what it happened **to** |
| `actor` | Who **did** it, since 0.103.0. Empty when nobody did, as for a daily task. |
| `client_id` | The client involved |
| `reason` | Short details |
| `request_id` | Meant to match the logs. **Always empty today.** |

`ip` and `user_agent` exist but are always empty. The one trace of an
address is a masked one in the `reason` of `anonymous_created`.

Exports from the console stop at `AUDIT_EXPORT_MAX_ROWS` rows (10,000).
The response then carries the header `x-cesauth-export-truncated`. Use a
narrower date range to get everything.

### Useful queries

Run each with `wrangler d1 execute cesauth --remote --command "…"`.

```sql
-- Everything one administrator did in the last week
SELECT seq, ts, kind, subject, reason FROM audit_events
WHERE actor = 'PRINCIPAL_ID' AND ts > unixepoch('now', '-7 days')
ORDER BY seq DESC;

-- Everything that happened to one user
SELECT seq, ts, kind, actor, reason FROM audit_events
WHERE subject = 'USER_ID' ORDER BY seq DESC LIMIT 100;

-- Failed sign-ins in the last hour
SELECT kind, count(*) FROM audit_events
WHERE kind IN ('auth_failed', 'magic_link_failed', 'mfa_failed',
               'mfa_locked_out', 'admin_login_failed')
  AND ts > unixepoch('now', '-1 hour')
GROUP BY kind;

-- All administrator activity
SELECT seq, ts, kind, actor, subject FROM audit_events
WHERE kind LIKE 'admin\_%' ESCAPE '\' ORDER BY seq DESC LIMIT 100;
```

A failed passkey sign-in is recorded as `auth_failed`; the kind
`webauthn_failed` exists but is not used. For the magic-link request step, `subject` is the
email address, not the user id.

## What to alert on

| Signal | Source | Why |
|---|---|---|
| 5xx responses above 1% for 5 minutes | Cloudflare notifications | Something is broken |
| Any log line with `category: storage` and `level: error` | Stored logs | D1, KV or a Durable Object is failing |
| `TAMPER DETECTED` in any log line | Stored logs | [Investigate the audit log](../expert/audit-log-hash-chain.md#when-the-check-fails) |
| `refresh_token_reuse_detected` | Audit log | A refresh token may have been stolen |
| `magic_link_delivery_failed` | Audit log | Users cannot sign in |
| `admin_login_failed`, more than a few | Audit log | Someone is guessing admin tokens |
| A `cron:last-run:*` record older than 26 hours, or with `success: false` | KV | [Daily maintenance](./cron-triggers.md#checking-that-it-ran) stopped |

Cloudflare can alert on the first. The others need a small scheduled job
of your own that reads D1 and KV, or your log platform.

## See also

- [Operational logging](../expert/logging.md) — how the code writes logs.
- [Runbook](./runbook.md) — what to do when an alert fires.
