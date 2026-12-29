//! Originally part of `crates/migrate-test/tests/migration_chain.rs`.
//! Split into a sibling file in v0.77.0 (test-file modularization track).

use rusqlite::Connection;
use super::common::*;

// RFC 051 — 0020: authenticators.tenant_id added
// ---------------------------------------------------------------------------

#[test]
fn authenticators_has_tenant_id_after_0020() {
    let conn = apply_all_migrations().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    let now = 1_700_000_000i64;

    // Create a user first so FK holds
    conn.execute(
        "INSERT INTO users (id, tenant_id, email_verified, account_type, status, created_at, updated_at)
         VALUES ('u-auth-t', 'tenant-default', 0, 'human_user', 'active', ?1, ?1)",
        rusqlite::params![now],
    ).unwrap();

    // Authenticator insert MUST include tenant_id now
    conn.execute(
        "INSERT INTO authenticators
           (id, user_id, tenant_id, credential_id, public_key, sign_count, created_at)
         VALUES ('aut-1', 'u-auth-t', 'tenant-default', 'cred-123', X'deadbeef', 0, ?1)",
        rusqlite::params![now],
    ).expect("authenticator insert with tenant_id must succeed after 0020");
}

#[test]
fn authenticators_tenant_index_exists_after_0020() {
    let conn = apply_all_migrations().unwrap();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type='index' AND name='idx_authenticators_tenant'",
        [], |row| row.get(0),
    ).unwrap();
    assert!(count > 0, "idx_authenticators_tenant must exist after 0020");
}

/// 0020 rebuilds the table with `tenant_id` third, while the column it
/// has just added to the old table is last. The copy must go by name, or
/// a database with passkeys cannot be upgraded without damaging them.
#[test]
fn migration_0020_keeps_every_column_of_an_existing_passkey() {
    let conn = apply_migrations_through("0019").unwrap();
    let now = 1_700_000_000i64;
    conn.execute_batch(&format!(
        "INSERT INTO tenants (id, slug, display_name, status, created_at, updated_at)
         VALUES ('t-other', 'other', 'Other', 'active', {now}, {now});
         INSERT INTO users (id, tenant_id, email_verified, account_type, status, created_at, updated_at)
         VALUES ('u-pk', 't-other', 0, 'human_user', 'active', {now}, {now});
         INSERT INTO authenticators
           (id, user_id, credential_id, public_key, sign_count, transports, aaguid,
            backup_eligible, backup_state, name, created_at, last_used_at)
         VALUES
           ('aut-full', 'u-pk', 'cred-full', X'0102030405', 7, '[\"internal\"]', 'aaguid-1',
            1, 0, 'Laptop', {now}, {later}),
           ('aut-bare', 'u-pk', 'cred-bare', X'0a0b', 0, NULL, NULL,
            0, 1, NULL, {now}, NULL);",
        later = now + 60,
    )).unwrap();

    apply_migrations_after(&conn, "0019").expect("upgrade with passkeys present");

    let read = |id: &str| -> String {
        conn.query_row(
            "SELECT quote(user_id) || '|' || quote(tenant_id) || '|' || quote(credential_id)
                 || '|' || quote(public_key) || '|' || quote(sign_count)
                 || '|' || quote(transports) || '|' || quote(aaguid)
                 || '|' || quote(backup_eligible) || '|' || quote(backup_state)
                 || '|' || quote(name) || '|' || quote(created_at)
                 || '|' || quote(last_used_at)
             FROM authenticators WHERE id = ?1",
            [id], |row| row.get(0),
        ).unwrap()
    };
    assert_eq!(read("aut-full"), format!(
        "'u-pk'|'t-other'|'cred-full'|X'0102030405'|7|'[\"internal\"]'|'aaguid-1'|1|0|'Laptop'|{now}|{}",
        now + 60,
    ));
    assert_eq!(read("aut-bare"), format!(
        "'u-pk'|'t-other'|'cred-bare'|X'0A0B'|0|NULL|NULL|0|1|NULL|{now}|NULL",
    ));
}
