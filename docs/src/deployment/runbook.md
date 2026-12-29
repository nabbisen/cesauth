# Operations runbook

Find the symptom, run the checks, apply the fix. For damage to data, keys
or the account, go to [Disaster recovery](./disaster-recovery.md).

Before you start, in the repository root:

```sh
export PATH="$PWD/node_modules/.bin:$PATH"
q() { wrangler d1 execute cesauth --remote --command "$1"; }
```

With named environments, add `--env production` to every command and use
that environment's database name.

| Symptom | Section |
|---|---|
| Many 5xx responses | [Errors spike](#errors-spike) |
| Everyone was signed out | [Everyone was signed out](#everyone-was-signed-out) |
| One person cannot sign in | [One user cannot sign in](#one-user-cannot-sign-in) |
| No sign-in mail arrives | [Mail does not arrive](#mail-does-not-arrive) |
| An admin token may have leaked | [An admin token leaked](#an-admin-token-leaked) |
| Clients reject every token | [Clients reject tokens](#clients-reject-tokens) |
| The audit log reports tampering | [When the check fails](../expert/audit-log-hash-chain.md#when-the-check-fails) |
| Daily maintenance did not run | [Daily maintenance stopped](#daily-maintenance-stopped) |

---

## Errors spike

**Check**

```sh
wrangler deployments list
wrangler tail --format=pretty --status=error
```

Also look at [Cloudflare's status page](https://www.cloudflarestatus.com).

**Fix**

| Cause | Action |
|---|---|
| It started with the last deploy | `wrangler rollback`, unless that release applied a migration. Then see [A bad deploy](./disaster-recovery.md#a-bad-deploy). |
| The log names a missing or invalid variable | Correct `wrangler.toml` and deploy. An idle timeout longer than `REFRESH_TOKEN_TTL_SECS` causes this. |
| `no such table` or `no such column` | A migration was not applied: `wrangler d1 migrations apply cesauth --remote` |
| A Rust panic, or "your Worker's code had hung" | A bug. Keep the tail output and report it. For `/userinfo` and `/introspect`, see [Known limitations](../known-limitations.md#signing-in). |
| Cloudflare has an incident | Wait, and tell your users. |

## Everyone was signed out

**Check** what ended the sessions:

```sh
q "SELECT kind, count(*) FROM audit_events
   WHERE kind LIKE 'session%' AND ts > unixepoch('now','-1 day') GROUP BY kind;"
```

| Result | Cause |
|---|---|
| Mostly `session_idle_timeout` | The idle timeout, 30 minutes by default. Raise `SESSION_IDLE_TIMEOUT_SECS` if that is too short for your users. |
| Mostly `session_absolute_timeout` | `SESSION_TTL_SECS`, 7 days by default. |
| Almost nothing | `SESSION_COOKIE_KEY` was replaced, or `WEBAUTHN_RP_ORIGIN` or the hostname changed. Old sessions cannot be recovered. |

## One user cannot sign in

**Check**

```sh
q "SELECT id, email, status, account_type FROM users WHERE email = 'alice@example.com';"
q "SELECT ts, kind, reason FROM audit_events
   WHERE subject IN ('USER_ID', 'alice@example.com') ORDER BY seq DESC LIMIT 20;"
```

**Fix**

| What you see | Action |
|---|---|
| No user | They used another address, or were never created. |
| `magic_link_delivery_failed` | [Mail does not arrive](#mail-does-not-arrive) |
| `magic_link_issued`, then nothing | The mail was sent. Ask them to check spam and the address. |
| `magic_link_failed` | Wrong or expired code. They request a new one. |
| `mfa_locked_out` | Five wrong authenticator codes. They start again. If it repeats, treat their mailbox as compromised. |
| `auth_failed` with a passkey | The passkey is not registered here, or was made for another hostname. |
| Nothing at all | The request did not reach cesauth, or was rate limited. |

Magic-link requests are limited to five per address in five minutes. The
page still says "check your inbox", so waiting is the only fix. No screen
or API shows or clears the counter.

If they lost their authenticator app, see
[A user lost their phone](./totp.md#a-user-lost-their-phone). If they lost
their only passkey, they can use a magic link and register a new one.

If it fails only through an application and only the first time, that is a
[known limitation](../known-limitations.md#signing-in).

## Mail does not arrive

**Check**

```sh
q "SELECT ts, kind, reason FROM audit_events
   WHERE kind LIKE 'magic_link_deliver%' ORDER BY seq DESC LIMIT 20;"
```

The [table in Email delivery](./email-delivery.md#monitoring) explains each
result. If deliveries succeed, look in the provider's own log for bounces
and blocks.

## An admin token leaked

1. **Disable it.** The console has no button for this. Use another Super
   token:
   ```sh
   q "SELECT id, name, role, last_used_at FROM admin_tokens WHERE disabled_at IS NULL;"
   curl -X POST -H "Authorization: Bearer $ADMIN" \
     https://auth.example.com/admin/console/tokens/TOKEN_ID/disable
   ```
   Without another Super token, do it in the database:
   ```sh
   q "UPDATE admin_tokens SET disabled_at = unixepoch() WHERE id = 'TOKEN_ID';"
   ```
   If it was `ADMIN_API_KEY`, replace that instead. It takes effect at once:
   ```sh
   openssl rand -hex 32 | tee /dev/tty | tr -d '\n' | wrangler secret put ADMIN_API_KEY
   ```
2. **See what it did.** Filter by `actor`, which is the token's id.
   `ADMIN_API_KEY` appears as `super-bootstrap`:
   ```sh
   q "SELECT ts, kind, subject, reason FROM audit_events
      WHERE actor = 'TOKEN_ID' ORDER BY seq DESC LIMIT 200;"
   ```
   Rows written before 0.103.0 have no `actor`.
3. **Undo it.** Look first at `admin_token_created`, `admin_client_created`,
   `admin_client_updated`, `admin_client_secret_rotated`, `role_granted` and
   `admin_user_created`. A token the attacker created keeps working until
   you disable it too.

## Clients reject tokens

**Check**

```sh
curl -s https://auth.example.com/.well-known/openid-configuration | jq -r .issuer
curl -s https://auth.example.com/jwks.json | jq -r '.keys[].kid'
grep -E '^(ISSUER|JWT_KID)' wrangler.toml
```

**Fix**

| What you see | Action |
|---|---|
| The issuer is not what clients expect | Put the old `ISSUER` back and deploy. Changing it needs a plan with every client. |
| `JWT_KID` is not in the key list | Register the public key: [step 5 of the first deployment](./production.md#step-5--create-the-schema-and-register-the-public-key). |
| Both match | The registered public key is not the pair of `JWT_SIGNING_KEY`. Derive it again from the private key and correct the row. |

## Daily maintenance stopped

**Check** by [reading the records](./cron-triggers.md#checking-that-it-ran).
The console's Operations screen lists the tasks but does not show results.

**Fix**

| What you see | Action |
|---|---|
| No records at all | `[triggers]` is missing, or its schedule does not match the code. See [Changing the schedule](./cron-triggers.md#changing-the-schedule). |
| `success: false` | Read `error_message`. One failed run is harmless; the next one catches up. |
| `audit_chain` failed because of tampering | [When the check fails](../expert/audit-log-hash-chain.md#when-the-check-fails) |
| `session_index_repair` in `dryrun` | Normal. Repairs are off by default. |

## Audit writes are slow

A log line `audit_append latency_ms=… retries=…` means that several
requests are writing audit rows at once. The writes are serialised, so
there is a ceiling; estimates are in
[ADR-017](../expert/adr/017-audit-append-performance.md).

If the lines keep coming, find the source:

```sh
q "SELECT kind, client_id, count(*) AS n FROM audit_events
   WHERE ts > unixepoch('now','-1 hour') GROUP BY kind, client_id ORDER BY n DESC LIMIT 10;"
```

`token_introspected` is the usual one. Ask that client to cache results,
or lower `INTROSPECTION_RATE_LIMIT_THRESHOLD`.

---

## Regular tasks

| How often | Task |
|---|---|
| Daily, automated | Export the database. Check that the last maintenance run succeeded. |
| Weekly | Look through administrator activity. Check that the `audit.yml` workflow is green. |
| Monthly | Review disabled and unused admin tokens. Update dependencies on staging. |
| Quarterly | [Rotate the signing key](./secrets.md#jwt-signing-key). [Restore a backup](./backup-restore.md#practise) as a test. |
| Yearly | [Practise a recovery](./disaster-recovery.md#practise-once-a-year). |

---

## Cleaning up codes logged by old versions

This applies only if you ran a version from **0.16.0 to 0.50.1** in
production. Those versions wrote magic-link codes into the audit log. The
codes expired long ago and cannot be used, so this is about hygiene, not
an open hole.

```sh
q "SELECT count(*) FROM audit_events
   WHERE kind = 'magic_link_issued' AND reason LIKE '%code=%';"
```

If the count is zero, D1 is clean. Before 0.32.0 the audit log was stored
in an R2 bucket. If you still have that bucket, delete it once you no
longer need it.

If the count is not zero, **leave the rows alone.** The code is stored
twice, in `reason` and in the hashed `payload`. Editing `reason` does not
remove it, and editing `payload` breaks the chain permanently. Let
retention remove the rows, and restrict who can read exports.
