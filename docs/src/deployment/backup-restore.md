# Backup & restore

## What to back up

| Where | Contents | Back up? |
|---|---|---|
| D1 | Users, tenants, clients, passkeys, roles, the audit log | **Yes** |
| Secrets | Signing, session, admin, TOTP and mail keys | **Yes**, in your own secret store when you create them |
| `wrangler.toml` | Resource ids and settings | Yes, in version control |
| Durable Objects | Sessions, refresh tokens, sign-ins in progress | Cannot be exported. If they are lost, everyone signs in again. |
| KV | Audit-chain checkpoint, **a standing tamper alarm**, results of the daily tasks | No export is needed, but losing it [makes an alarm disappear](../expert/storage.md#kv-is-small-but-not-disposable). Write down an open alarm before you replace the namespace. |
| R2 | Unused | No |

D1 and the secrets belong together. **Without the matching
`TOTP_ENCRYPTION_KEY`, a restored database locks out every user with an
authenticator app.**

## Two kinds of D1 backup

**Time Travel** is built in. It returns the same database to any minute in
the last 30 days, and is the right tool for a recent mistake:

```sh
wrangler d1 time-travel info    cesauth
wrangler d1 time-travel restore cesauth --timestamp=2026-12-29T10:00:00Z
```

It does not help if the database or the account is gone.

**Exports** are files you keep yourself:

```sh
wrangler d1 export cesauth --remote --output cesauth-$(date +%Y%m%d).sql
```

Take one daily, one before every migration, and keep several days of them
outside the Cloudflare account that holds the database. An export contains
personal data and password-equivalent hashes, so encrypt it and restrict
who can read it.

### Automating exports

Run the export from any scheduler you trust. In GitHub Actions:

```yaml
name: D1 backup
on:
  schedule:
    - cron: '0 3 * * *'      # before the 04:00 UTC maintenance run
jobs:
  backup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - name: Export and encrypt
        env:
          CLOUDFLARE_API_TOKEN: ${{ secrets.CF_API_TOKEN }}
          CLOUDFLARE_ACCOUNT_ID: ${{ secrets.CF_ACCOUNT_ID }}
        run: |
          node_modules/.bin/wrangler d1 export cesauth --remote --output cesauth.sql
          # Encrypt cesauth.sql here, then upload it to storage outside
          # Cloudflare. Do not upload it as a workflow artifact.
```

## Restoring from an export

Restore into a **new, empty** database. Do not run migrations on it first:
the export already contains the tables.

```sh
wrangler d1 create cesauth-restored
```

Put the new name and id in the `[[d1_databases]]` block of
`wrangler.toml`, then:

```sh
wrangler d1 execute cesauth-restored --remote --file cesauth-20261229.sql
wrangler d1 migrations apply cesauth-restored --remote   # only newer ones run
wrangler d1 execute cesauth-restored --remote --command "SELECT count(*) FROM users;"
make build-frontend && wrangler deploy
```

Everything written after the backup is lost. In particular:

- Changes made since then, such as a disabled admin token or a deleted
  user, are undone. Go through what happened in between.
- Sessions live outside D1, so users stay signed in, including any that
  the restored data does not know.

### Expect an audit alarm

The audit log's checkpoint is in KV, not in D1. After any restore to an
earlier point it refers to rows that no longer exist, and the next check
reports tampering. That is the check doing its job.

Confirm that the restore is the cause and record it in your incident log.
Then use **Acknowledge** and **Verify now** at
`/admin/console/audit/chain`.

If retention had already deleted rows from that database, **Verify now**
[reports a false alarm](../known-limitations.md#operations) and the page
cannot return to normal. Keep your note about the cause.

## Practise

Restore a backup into a throwaway database once a quarter. A backup that
has never been restored is a guess.

## Copying production data to staging

Do not restore a production export into staging: it contains real users.
See [Data migration](./data-migration.md) for the state of the redacting
tool.
