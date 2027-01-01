//! What the tenancy console's pages read (RFC 189 §3.5). The Worker writes
//! these types and the page reads the same ones, so JSON that does not fit is
//! a failure and not a half-filled page.

use serde::{Deserialize, Serialize};

use crate::billing::types::Subscription;
use crate::tenancy::types::Tenant;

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
