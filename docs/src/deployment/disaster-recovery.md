# Disaster recovery

Use this page when production is broken in a way the
[runbook](./runbook.md) does not cover. Find the heading that matches, and
work through the steps in order.

The commands assume the single-environment setup from
[the first deployment](./production.md). With named environments, add
`--env production` to **every** command, including `deploy`, and use that
environment's database name.

| Situation | You will lose | Section |
|---|---|---|
| The last deploy broke something | Nothing | [A bad deploy](#a-bad-deploy) |
| A migration damaged data | Writes since the restore point | [A migration went wrong](#a-migration-went-wrong) |
| Rows were deleted or changed | Writes since the restore point | [Data was damaged](#data-was-damaged) |
| The signing key leaked | Access tokens already issued. Users stay signed in, unless you replace the session key too. | [A JWT signing key leaked](#a-jwt-signing-key-leaked) |
| The signing key was lost | Nothing | [A JWT signing key was lost](#a-jwt-signing-key-was-lost) |
| An attacker had Cloudflare access | Everyone's sessions, every credential | [The account was compromised](#the-cloudflare-account-was-compromised) |
| The Worker used the wrong database | Depends | [Wrong database](#the-worker-used-the-wrong-database) |
| Cloudflare is down | Nothing | Wait, and tell your users. cesauth runs only on Cloudflare. |

## A bad deploy

```sh
wrangler deployments list
wrangler rollback
```

Then check sign-in and `/.well-known/openid-configuration`.

If the bad release also applied a migration, a rollback may not be enough:
an older Worker can fail against the newer tables. If it does, deploy a
fixed newer version instead of going further back.

## A migration went wrong

1. Stop. Do not run more migrations or deploy.
2. If nothing was lost, fix it forward with a new migration that takes the
   next free number.
3. If data was lost, return the database to the moment before:
   ```sh
   wrangler d1 time-travel restore cesauth --timestamp=2026-12-29T10:00:00Z
   ```
   All writes after that time are discarded.
4. If you need both the old rows and the new writes, restore your
   pre-migration export into a **separate** database, and copy the missing
   rows across by hand.
5. Expect [an audit alarm](./backup-restore.md#expect-an-audit-alarm).

## Data was damaged

1. **Stop further writes.** Detach the hostname from the Worker. cesauth
   has no maintenance mode.
2. Keep the evidence:
   ```sh
   wrangler d1 export cesauth --remote --output damaged-$(date +%Y%m%dT%H%M).sql
   ```
3. Return to a good moment with Time Travel, or
   [restore an export](./backup-restore.md#restoring-from-an-export).
4. Use the audit rows in the damaged export to see what happened after the
   restore point. They record who did what to which id, but not enough to
   replay the changes automatically.
5. Attach the hostname again, and find out what caused it.

## A JWT signing key leaked

Whoever holds the key can create valid tokens for any user, until the
key's row is **deleted**. Setting `retired_at` has no effect.

1. Generate a new key and derive `$PUBKEY`, as in
   [step 4 of the first deployment](./production.md#step-4--generate-the-signing-key).
   Choose a new key id.
2. Set that id as `JWT_KID` in `wrangler.toml`.
3. Swap the keys. Run these without a pause; sign-in fails until the last
   one finishes:
   ```sh
   wrangler d1 execute cesauth --remote --command "
     INSERT INTO jwt_signing_keys (kid, public_key, alg, created_at, retired_at)
     VALUES ('cesauth-2026-emergency', '$PUBKEY', 'EdDSA', strftime('%s','now'), NULL);
     DELETE FROM jwt_signing_keys WHERE kid <> 'cesauth-2026-emergency';"
   wrangler secret put JWT_SIGNING_KEY < "$KEY"
   make build-frontend && wrangler deploy
   ```
4. If other secrets may have leaked with it, replace `SESSION_COOKIE_KEY`
   too. That signs everyone out.
5. Tell the teams that run client applications to clear their cached
   `/jwks.json`. Until they do, their applications still accept forged
   tokens.

## A JWT signing key was lost

If the running Worker still has the key, nothing is broken yet. Follow the
normal [rotation](./secrets.md#jwt-signing-key). No data depends on the
old key.

A lost `TOTP_ENCRYPTION_KEY` is different; see
[TOTP](./totp.md#if-the-key-is-lost).

## The Cloudflare account was compromised

The attacker could read and change everything, so treat every credential
as known and **the data as altered**.

1. Revoke Cloudflare API tokens and sessions, and reset the logins.
2. If you still can, export the database as evidence. For recovery, prefer
   an export made **before** the compromise and stored elsewhere.
3. Set up a new account and follow
   [Moving a deployment](./data-migration.md#moving-a-deployment), with
   every secret newly generated. Keep `TOTP_ENCRYPTION_KEY` only if your
   users could not otherwise get in; it is known to the attacker, so plan
   to have everyone enrol again.
4. **Before you attach the hostname**, clean the restored data:
   ```sh
   # Remove every old signing key and admin token.
   wrangler d1 execute cesauth --remote --command "
     DELETE FROM jwt_signing_keys WHERE kid <> 'your-new-kid';
     DELETE FROM admin_tokens;"

   # Review by hand.
   wrangler d1 execute cesauth --remote --command "
     SELECT id, name, redirect_uris, created_at FROM oidc_clients;"
   wrangler d1 execute cesauth --remote --command "
     SELECT * FROM role_assignments ORDER BY granted_at DESC;"
   ```
   Look for clients and redirect addresses you do not recognise, and for
   roles nobody approved. Rotate every client's secret.
5. Look for users and passkeys created during the compromise. A passkey the
   attacker added keeps working after every secret is replaced.
6. Deploy, run the [smoke tests](./preflight.md#j--smoke-tests-after-the-deploy),
   and move the hostname.
7. Tell your users and, where the law requires it, the authorities. Ask
   your legal counsel early, because deadlines can be short.

## The Worker used the wrong database

1. Correct `database_id`, or roll back, and deploy.
2. Compare the audit rows of both databases from the time of the wrong
   deploy.
3. Copy rows back by hand. Audit rows cannot be merged, because each one
   depends on the one before it; keep the export as the record.

Treat a change to `database_id` as carefully as a migration.

## Practise once a year

- Restore a backup into a new account.
- Rotate the signing key.
- Break a migration on staging, and recover.

Write down the longest outage and the most data loss you can accept, and
check that the practice run stayed within them.
