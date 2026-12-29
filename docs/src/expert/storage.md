# Where data is stored

| Store | Holds | Why there |
|---|---|---|
| **Durable Objects** | Codes and challenges, sessions, refresh token families, rate-limit counters | One object handles one request at a time, so nothing can be used twice |
| **D1** | Users, passkeys, clients, tenants, roles, admin tokens, public signing keys, the audit log | Relational data that must be searched |
| **KV** | Audit checkpoint, results of daily tasks, Turnstile flags | Small values that tolerate delay |
| **R2** | Nothing today. The `ASSETS` bucket is bound but not used for user data. | |

The database tables are described in [Data model](./data-model.md).

## Durable Objects

| Class | One object per | Contents |
|---|---|---|
| `AuthChallenge` | Handle | An authorization code, a waiting `/authorize` request, a passkey challenge, a magic-link code (hashed) or a waiting authenticator check |
| `ActiveSession` | Session | User, method, start, last use, revocation |
| `RefreshTokenFamily` | Family | Current and recently retired token ids, scopes, start, last rotation |
| `RateLimit` | Counter | Count and start of the window |

## The rule

> **Anything that could be used twice or forged belongs in a Durable
> Object, never in KV or D1.**

D1 and KV can return an old value for a moment. For a profile that is
harmless. For a one-time code it would let two people use it. The code
enforces the rule by giving every store its own trait instead of one
general "key-value" trait; see [Ports and adapters](./ports-adapters.md).

## KV is small but not disposable

| Key | Holds | If it is lost |
|---|---|---|
| `chain:checkpoint` | The last verified audit row | The next check starts from the beginning. If retention has deleted rows, it [reports a false alarm](../known-limitations.md#operations). |
| `chain:last_result` | The result of the last audit check, including a standing alarm | **An alarm disappears** |
| `cron:last-run:*` | Results of the daily tasks, for 8 days | You cannot see whether they ran |
| `turnstile:required:*` | A flag for one rate-limit window | One challenge fewer |

The discovery document and the key set are not in KV. They are built for
every request, and browsers and clients may cache them for five minutes.

## The audit log

The audit log is the D1 table `audit_events`. Before 0.32.0 it was a set of
files in R2; cesauth no longer reads or writes them. See
[Audit log](./audit-log-hash-chain.md).
