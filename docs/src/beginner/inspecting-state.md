# Inspecting state

## The audit log

What happened, in the order it happened. In development mode there is a
simple way to read it:

```sh
curl -s 'http://localhost:8787/__dev/audit?limit=20' | jq -c '.rows[] | [.seq, .kind, .subject]'
curl -s 'http://localhost:8787/__dev/audit?kind=token_issued&body=1' | jq '.rows[0]'
```

The newest row comes first.

| Parameter | Meaning |
|---|---|
| `kind`, `subject` | Only these |
| `since`, `until` | Unix seconds |
| `limit` | 20 unless given, at most 100 |
| `body=1` | All columns |

This address answers `404` unless `WRANGLER_LOCAL="1"` is set in `.dev.vars`.
On a server, use the [audit screen](../expert/audit-log-hash-chain.md).

## The database

```sh
q() { wrangler d1 execute cesauth --local --command "$1"; }
q "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
q "SELECT id, email, status FROM users;"
q "SELECT sql FROM sqlite_master WHERE name='users';"
```

Commands of the `sqlite3` shell such as `.tables` do not work here.
[Data model](../expert/data-model.md) describes the tables.

## Sessions, codes and refresh tokens

These are in Durable Objects, which cannot be queried. The table
`user_sessions` lists the sessions, and the audit log shows what happened to
tokens.

## Logs

They appear in the terminal of `wrangler dev`, one JSON object per line. To
see more, add this to `.dev.vars` and restart:

```text
LOG_LEVEL="debug"
LOG_EMIT_SENSITIVE="1"
```

Without the second line, messages about sign-in, sessions, keys and codes are
left out, because they can contain personal data. See
[Logging](../expert/logging.md).
