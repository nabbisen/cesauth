//! In-memory tenancy port implementations.

pub mod groups;
pub mod memberships;
pub mod organizations;
pub mod tenants;

pub use groups::InMemoryGroupRepository;
pub use memberships::InMemoryMembershipRepository;
pub use organizations::InMemoryOrganizationRepository;
pub use tenants::InMemoryTenantRepository;

/// What `WHERE key > ?after ORDER BY key LIMIT ?` gives. `str` orders by
/// bytes, as SQLite does.
fn page_of<T>(mut rows: Vec<T>, key: impl Fn(&T) -> &str, after: Option<&str>, limit: u32) -> Vec<T> {
    rows.retain(|r| key(r) > after.unwrap_or(""));
    rows.sort_by(|a, b| key(a).cmp(key(b)));
    rows.truncate(limit as usize);
    rows
}

#[cfg(test)]
mod tests;
