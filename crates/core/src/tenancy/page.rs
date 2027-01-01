//! One page of a list in the tenancy console (RFC 189 §3.4).
//!
//! The reader asks storage for one row more than it shows, after the key of
//! the last row it already has. The extra row only says that there are more.
//! The key and the order are the same comparison, by bytes, so rows added
//! while someone pages are never shown twice.

use serde::{Deserialize, Serialize};

/// Rows on one page.
pub const PAGE_SIZE: usize = 50;
/// Rows to read for one page.
pub const PAGE_READ: u32 = PAGE_SIZE as u32 + 1;

// The part of each page query after `SELECT <columns> `. It is here so that
// the D1 adapter and the SQL test run the same text. `?…after` is `''` for the
// first page: no key is empty.

/// All tenants, deleted ones too. Binds: after, limit.
pub const TENANTS_SQL: &str =
    "FROM tenants WHERE slug > ?1 ORDER BY slug LIMIT ?2";
/// A tenant's organizations, deleted ones too. Binds: tenant, after, limit.
pub const ORGANIZATIONS_SQL: &str =
    "FROM organizations WHERE tenant_id = ?1 AND slug > ?2 ORDER BY slug LIMIT ?3";
/// Groups directly under a tenant, not the deleted ones: they cannot be
/// restored. Binds: tenant, after, limit.
pub const TENANT_GROUPS_SQL: &str =
    "FROM groups WHERE tenant_id = ?1 AND parent_kind = 'tenant' AND status != 'deleted' \
     AND slug > ?2 ORDER BY slug LIMIT ?3";
/// A tenant's members. Binds: tenant, after, limit.
pub const TENANT_MEMBERS_SQL: &str =
    "FROM user_tenant_memberships WHERE tenant_id = ?1 AND user_id > ?2 ORDER BY user_id LIMIT ?3";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// The key to ask for the next page with; `null` on the last page.
    pub next: Option<String>,
    /// Whether the reader may change things. Only the tenant list says it
    /// here: the tenant page's lists learn it from the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_manage: Option<bool>,
}

impl<T> Page<T> {
    /// The page shown for `rows`, which were read with a limit of
    /// [`PAGE_READ`].
    pub fn cut(mut rows: Vec<T>, key: impl Fn(&T) -> &str) -> Self {
        let more = rows.len() > PAGE_SIZE;
        rows.truncate(PAGE_SIZE);
        let next = if more { rows.last().map(|r| key(r).to_owned()) } else { None };
        Page { items: rows, next, can_manage: None }
    }
}
