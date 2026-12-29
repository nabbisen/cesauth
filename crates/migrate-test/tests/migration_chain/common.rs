//! Shared helpers for migration_chain integration tests.
//!
//! Split out from `tests/migration_chain.rs` in v0.77.0.

use rusqlite::{Connection, Result as RusqliteResult};
use std::{fs, path::PathBuf};


/// Path to the workspace-root `migrations/` directory.
pub fn migrations_dir() -> PathBuf {
    // The integration test binary runs from the workspace root or a
    // crate-local CWD.  We walk upward until we find `migrations/`.
    let mut dir = std::env::current_dir().expect("current_dir");
    loop {
        let candidate = dir.join("migrations");
        if candidate.is_dir() {
            return candidate;
        }
        if !dir.pop() {
            panic!(
                "Could not find migrations/ directory from {:?}",
                std::env::current_dir().unwrap()
            );
        }
    }
}

/// Open an in-memory SQLite database and apply every migration in
/// lexical order.  Returns the open connection.
pub fn apply_all_migrations() -> RusqliteResult<Connection> {
    let conn = Connection::open_in_memory()?;

    // Enable foreign keys for the session so that FK violations
    // surface during the apply loop.
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;

    let mdir = migrations_dir();
    let mut files: Vec<_> = fs::read_dir(&mdir)
        .unwrap_or_else(|e| panic!("read migrations dir {:?}: {e}", mdir))
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map(|x| x == "sql")
                .unwrap_or(false)
        })
        .map(|e| e.path())
        .collect();
    files.sort(); // lexical order == numeric order for 0001..NNN

    for path in &files {
        let sql = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {:?}: {e}", path));
        // SQLite's PRAGMA foreign_key_check inside a migration returns
        // rows on violation; we ignore the result here (the FK-check
        // test below catches violations post-apply).
        conn.execute_batch(&sql)
            .unwrap_or_else(|e| panic!("apply {:?}: {e}", path));
    }

    Ok(conn)
}

/// Open an in-memory SQLite database and apply only the migrations up
/// to and including the one whose filename starts with `prefix` (e.g.
/// `"0020"`). **RFC 187 round 2 F-3**: lets a test genuinely put a row
/// in the database the way it looked BEFORE a later migration ran,
/// rather than inserting after `apply_all_migrations()` has already
/// applied everything — the shape `migration_0021_does_not_backfill_
/// existing_rows` needed and did not have.
pub fn apply_migrations_through(prefix: &str) -> RusqliteResult<Connection> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;

    let mdir = migrations_dir();
    let mut files: Vec<_> = fs::read_dir(&mdir)
        .unwrap_or_else(|e| panic!("read migrations dir {:?}: {e}", mdir))
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "sql").unwrap_or(false))
        .map(|e| e.path())
        .collect();
    files.sort();

    let cutoff = files.iter().position(|p| {
        p.file_name().and_then(|n| n.to_str())
            .map(|n| n.starts_with(prefix))
            .unwrap_or(false)
    }).unwrap_or_else(|| panic!("no migration file starts with {prefix:?}"));

    for path in &files[..=cutoff] {
        let sql = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {:?}: {e}", path));
        conn.execute_batch(&sql)
            .unwrap_or_else(|e| panic!("apply {:?}: {e}", path));
    }

    Ok(conn)
}

/// Apply every migration after the one whose filename starts with
/// `prefix`, on a database prepared with `apply_migrations_through`.
pub fn apply_migrations_after(conn: &Connection, prefix: &str) -> RusqliteResult<()> {
    let mut files: Vec<_> = fs::read_dir(migrations_dir())
        .expect("read migrations dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "sql").unwrap_or(false))
        .collect();
    files.sort();

    let cutoff = files.iter().position(|p| {
        p.file_name().and_then(|n| n.to_str())
            .map(|n| n.starts_with(prefix))
            .unwrap_or(false)
    }).unwrap_or_else(|| panic!("no migration file starts with {prefix:?}"));

    for path in &files[cutoff + 1..] {
        let sql = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {:?}: {e}", path));
        conn.execute_batch(&sql)?;
    }
    Ok(())
}

/// Return the expected SCHEMA_VERSION: the count of *.sql files in
/// migrations/.
pub fn expected_schema_version() -> u32 {
    let mdir = migrations_dir();
    fs::read_dir(&mdir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map(|x| x == "sql")
                .unwrap_or(false)
        })
        .count() as u32
}

// ---------------------------------------------------------------------------
