# Schema migrations

The schema is the ordered set of files in `migrations/`. You apply them
with wrangler, before you deploy the version that needs them. **The Worker
never applies them itself.**

```sh
wrangler d1 migrations list  cesauth --remote     # what is pending
wrangler d1 export           cesauth --remote --output before-upgrade.sql
wrangler d1 migrations apply cesauth --remote
```

Always go through `migrations apply`. It records what has run. Running a
file by hand with `d1 execute --file` does not, and the next `apply` will
try to run it again.

Check the result:

```sh
wrangler d1 execute cesauth --remote --command \
  "SELECT value FROM schema_meta WHERE key = 'schema_version';"
```

The value should equal the number of the newest file in `migrations/`.

## Before you upgrade an existing database

Migrations only go forward, and several rebuild a table: they rename it,
create the new shape, copy the rows and drop the old one (0004, 0012,
0013, 0016, 0017 and 0020). So:

- Take the export above every time.
- Try the upgrade on a staging copy first.
- Keep the time between applying and deploying short. The old Worker may
  fail against the new shape.

### Migration 0020 fails if you have passkeys

> **Stop if you are upgrading from 0.57.0 or earlier and any user has
> registered a passkey.** As shipped, `0020_authenticator_tenant_id.sql`
> copies columns by position, and the positions differ. Depending on the
> data, it either fails or writes values into the wrong columns, which
> destroys the passkeys.

See whether you are affected:

```sh
wrangler d1 migrations list cesauth --remote                # is 0020 pending?
wrangler d1 execute cesauth --remote --command "SELECT count(*) FROM authenticators;"
```

If 0020 is pending and the count is not zero, change one statement in your
copy of the file before you apply it. Replace

```sql
INSERT INTO authenticators SELECT * FROM authenticators_pre_0020;
```

with

```sql
INSERT INTO authenticators
  (id, user_id, tenant_id, credential_id, public_key, sign_count, transports,
   aaguid, backup_eligible, backup_state, name, created_at, last_used_at)
SELECT
   id, user_id, tenant_id, credential_id, public_key, sign_count, transports,
   aaguid, backup_eligible, backup_state, name, created_at, last_used_at
FROM authenticators_pre_0020;
```

This version was tested against SQLite, not against D1. Try it on a copy
of your database first.

A new installation is not affected, and neither is a database with no
passkeys.

### Which release brought which migration

| Upgrading past | Adds |
|---|---|
| 0.54.0 | up to 0015 |
| 0.55.0 | 0016, 0017 |
| 0.56.0 | 0018 invitations, 0019 deletion requests |
| 0.58.0 | 0020 authenticator tenant (see above) |
| 0.103.0 | 0021 audit actor |

## If a migration fails

Stop, and do not deploy. D1 can return a database to an earlier moment
within the last 30 days, which is usually the quickest way back:

```sh
wrangler d1 time-travel restore cesauth --timestamp=2026-12-29T10:00:00Z
```

This discards **every** write after that time. The alternatives are in
[Disaster recovery](./disaster-recovery.md#a-migration-went-wrong).

## Writing a migration

- Take the next free number and never edit a file that has been released.
- When you rebuild a table, name the columns on both sides of the copy.
- Update `schema_version`, `SCHEMA_VERSION` in
  `crates/core/src/migrate/types.rs`, and the
  [data model](../expert/data-model.md).
- Test with rows **already present** before your migration runs, then run
  `cargo test -p cesauth-migrate-test`.
