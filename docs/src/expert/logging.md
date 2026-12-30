# Logging

cesauth keeps two records:

| | Audit log | Operational log |
|---|---|---|
| Question | Who did what, and when? | Why did this request fail? |
| Where | The D1 table [`audit_events`](./audit-log-hash-chain.md) | Standard output, read with `wrangler tail` |
| Kept | 365 days by default | Only while you watch, or as long as your log service keeps it |

This page is about the second. For reading it in production, see
[Observability](../deployment/observability.md).

## Format

One JSON object per line:

```json
{"ts":1715712445,"level":"info","category":"http","msg":"/token grant_type=authorization_code","subject":"demo-cli"}
```

| Field | Notes |
|---|---|
| `ts` | Unix seconds |
| `level` | `trace`, `debug`, `info`, `warn`, `error` |
| `category` | See below |
| `msg` | Text |
| `subject` | Optional: a client id, user id or counter name |
| `request_id` | Meant to hold Cloudflare's `cf-ray`. **Never written today**, so lines of one request cannot be matched; use the time and `subject`. |

A few lines, mostly serious errors, are plain text and not JSON.

## Categories

| Category | Sensitive | About |
|---|---|---|
| `http` | | Requests |
| `rate_limit` | | Limits and escalation |
| `storage` | | Failures of D1, KV and Durable Objects |
| `config` | | Variables and secrets. Names only, never values. |
| `dev` | | Development routes |
| `auth` | **yes** | Sign-in and tokens. Can hold user and credential ids. |
| `session` | **yes** | Sessions. Can hold user and session ids. |
| `crypto` | **yes** | Signing and verification. Can hold key ids. |
| `magic` | **yes** | Mail delivery. Can hold the email address. |

**Sensitive categories are dropped by default, at every level.** That hides
the reason for most sign-in failures.

## Settings

| Variable | Default | |
|---|---|---|
| `LOG_LEVEL` | `info` | The lowest level to write |
| `LOG_EMIT_SENSITIVE` | `"0"` | `"1"` writes sensitive categories too |

Both are ordinary variables in `wrangler.toml` (or `.dev.vars` locally). To
investigate in production, set `LOG_EMIT_SENSITIVE = "1"`, deploy,
reproduce the problem, and **set it back**. While it is on, your logs contain
personal data.

## Writing a log line

```rust
use crate::log::{self, Category, Level};

log::emit(&cfg.log, Level::Info, Category::Http,
          &format!("/authorize client_id={}", ar.client_id),
          Some(&ar.client_id));
```

- Never log a code, token, key or cookie, in any category.
- If the line can identify a person, use a sensitive category.
- If someone may need the fact next month, write an audit event as well.
- Errors for the user go through `error::oauth_error_response`, not the log.
