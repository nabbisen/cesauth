//! What the tenancy console's pages read (RFC 189 §3.5). The Worker writes
//! these types and the page reads the same ones, so JSON that does not fit is
//! a failure and not a half-filled page.

use serde::{Deserialize, Serialize};

use crate::billing::types::Subscription;
use crate::ports::{PortError, PortResult};
use crate::tenancy::types::{Tenant, TenantStatus};

/// Every tenant counted once, by its status. Binds: nothing.
pub const TENANTS_BY_STATUS_SQL: &str =
    "SELECT status, COUNT(*) AS n FROM tenants GROUP BY status";

/// How many tenants there are, by status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantStatusCounts {
    pub pending:   i64,
    pub active:    i64,
    pub suspended: i64,
    pub deleted:   i64,
}

impl TenantStatusCounts {
    /// Count `n` more tenants with `status`.
    pub fn add(&mut self, status: TenantStatus, n: i64) {
        match status {
            TenantStatus::Pending   => self.pending += n,
            TenantStatus::Active    => self.active += n,
            TenantStatus::Suspended => self.suspended += n,
            TenantStatus::Deleted   => self.deleted += n,
        }
    }

    /// The rows of [`TENANTS_BY_STATUS_SQL`]. A status that is not one of the
    /// four is an error: leaving it out would make the total wrong.
    pub fn from_rows<'a>(rows: impl IntoIterator<Item = (&'a str, i64)>) -> PortResult<Self> {
        let mut counts = Self::default();
        for (status, n) in rows {
            let status = match status {
                "pending"   => TenantStatus::Pending,
                "active"    => TenantStatus::Active,
                "suspended" => TenantStatus::Suspended,
                "deleted"   => TenantStatus::Deleted,
                _           => return Err(PortError::Serialization),
            };
            counts.add(status, n);
        }
        Ok(counts)
    }

    pub fn total(&self) -> i64 {
        self.pending + self.active + self.suspended + self.deleted
    }
}

/// `/admin/tenancy.json`, the overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview {
    pub pending:    i64,
    pub active:     i64,
    pub suspended:  i64,
    pub deleted:    i64,
    pub total:      i64,
    /// Whether the reader may change things.
    pub can_manage: bool,
}

impl Overview {
    pub fn new(counts: TenantStatusCounts, can_manage: bool) -> Self {
        Self {
            pending:   counts.pending,
            active:    counts.active,
            suspended: counts.suspended,
            deleted:   counts.deleted,
            total:     counts.total(),
            can_manage,
        }
    }
}

/// `detail.json` of a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantDetail {
    pub tenant: Tenant,
    /// Users whose home is this tenant. Not the number of its members.
    pub home_users: i64,
    /// `null` when the tenant has none. Then no plan limits apply.
    pub subscription: Option<SubscriptionView>,
    /// Whether the reader may change things. The routes check by themselves.
    pub can_manage: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionView {
    #[serde(flatten)]
    pub subscription: Subscription,
    pub plan: PlanName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanName {
    pub slug: String,
    pub display_name: String,
}

#[cfg(test)]
mod tests;
