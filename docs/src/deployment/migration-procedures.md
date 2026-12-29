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

### Migration 0020 and existing passkeys

Releases before 0.112.0 shipped `0020_authenticator_tenant_id.sql` with a
statement that fails, or damages passkeys, on a database that already has
some. Apply it from 0.112.0 or later.

If you have **already** applied the old file to a database that had passkeys,
and it did not stop with an error, check them before anything else:

```sh
wrangler d1 execute cesauth --remote --command \
  "SELECT id, tenant_id, credential_id, typeof(public_key) FROM authenticators LIMIT 20;"
```

`tenant_id` must name a tenant and `typeof(public_key)` must be `blob`. If
they do not, [restore the database](#if-a-migration-fails) to a time before
the upgrade, then apply the corrected file.

### Which release brought which migration

| Upgrading past | Adds |
|---|---|
| 0.54.0 | up to 0015 |
| 0.55.0 | 0016, 0017 |
| 0.56.0 | 0018 invitations, 0019 deletion requests |
| 0.58.0 | 0020 authenticator tenant ([see above](#migration-0020-and-existing-passkeys)) |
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
