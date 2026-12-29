# Data migration (`cesauth-migrate`)

`cesauth-migrate` is a command-line tool meant to move a deployment's data
between Cloudflare accounts, and to make redacted copies.

> **Import does not work today.** `export` and `verify` run, but `import`
> and `refresh-staging` cannot write into a real cesauth database. To move
> a deployment, use a [D1 export](#moving-a-deployment) instead.

## What works

| Command | State |
|---|---|
| `export` | Works. Signed file of the tables listed below. |
| `verify` | Works, offline. |
| `list-profiles` | Works. |
| `import` | **Fails** when it writes. |
| `refresh-staging` | **Fails**, for the same reasons. |

Why import fails:

- It inserts rows and never replaces them. A migrated database already
  holds the default tenant, the built-in roles, permissions and plans, and
  the first audit row, so those inserts collide.
- It writes tables in alphabetical order, so rows arrive before the ones
  they refer to.
- It passes each table to wrangler as a single command-line argument,
  which the operating system limits.
- Passkey public keys and TOTP secrets are probably written back as text
  instead of binary.

The prompt in `refresh-staging` says it will overwrite the destination. It
does not. A failed import may leave some tables written; discard that
database and create a new one.

## Moving a deployment

A plain D1 export carries the schema and every row, and it restores
cleanly.

1. **Stop writes at the source**, or accept losing what happens after the
   export. Detaching the hostname is the simplest way.
2. Export the source:
   ```sh
   wrangler d1 export cesauth --remote --output move.sql
   sha256sum move.sql
   ```
3. Send the file over an encrypted channel, and the checksum over another
   one. The file contains personal data.
4. In the destination account (`wrangler logout`, then `wrangler login`),
   follow [the first deployment](./production.md), with two changes:
   - Instead of step 5, create an empty database and
     [restore the file](./backup-restore.md#restoring-from-an-export) into
     it. Then register the new signing key's public half.
   - Set `TOTP_ENCRYPTION_KEY` and `TOTP_ENCRYPTION_KEY_ID` to the
     **source's** values. Generate every other secret fresh.
5. Move the hostname. Keep the same `ISSUER` and `WEBAUTHN_RP_ID`, or
   existing passkeys and client configurations stop working.
6. When tokens signed at the source have expired, delete the source's row
   from `jwt_signing_keys` in the destination.

Users sign in again once, because sessions do not move.

If you are moving because the source was compromised, follow
[Disaster recovery](./disaster-recovery.md#the-cloudflare-account-was-compromised)
instead. Its data cannot be trusted as it is.

## Exporting

```sh
cargo install --path crates/migrate
export PATH="$PWD/node_modules/.bin:$PATH"    # the tool calls wrangler

cesauth-migrate export \
  --output     cesauth-20261229.cdump \
  --account-id "$ACCOUNT_ID" \
  --database   cesauth
```

The tool reads the database through **whatever account wrangler is logged
in to**. `--account-id` is only written into the file; it selects nothing.
Check with `wrangler whoami` first.

The export prints a 16-character fingerprint. The person who receives the
file runs

```sh
cesauth-migrate verify --input cesauth-20261229.cdump
```

and compares the fingerprint with yours over another channel. If they
differ, the file was changed or replaced on the way. `verify` does not say
whether the file was limited to certain tenants.

### What is left out

Secrets, sessions, refresh tokens, `user_sessions`, pending
**invitations** and pending **deletion requests** are not exported. If you
rely on an export for a user's erasure request, handle those requests
separately.

### Redaction profiles

`--profile prod-to-staging` replaces `users.email` with a synthetic
address and `users.display_name` with a fixed text, and drops the TOTP
tables. `prod-to-dev` also removes client and admin-token names.

> **The result still contains real email addresses.** The audit log is
> exported unchanged, and magic-link and invitation events record the
> address. Do not treat a redacted file as anonymous.

### One tenant only

`--tenant <id>` limits the tables that have their own tenant column. It
does **not** limit the rest: passkeys, TOTP rows, consents, grants, role
assignments, organization and group memberships, subscription history,
admin tokens, clients, and the **whole audit log** are exported for every
tenant.

Do not hand such a file to a tenant, or use it to answer a data-access
request. It would disclose other tenants' data.
