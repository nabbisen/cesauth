//! `GET /admin/tenancy` — the overview: how many tenants there are, by status
//! (RFC 189 §3.7).

use cesauth_cf::tenancy::CloudflareTenantRepository;
use cesauth_core::admin::policy::role_allows;
use cesauth_core::admin::types::AdminAction;
use cesauth_core::tenancy::console::Overview;
use cesauth_core::tenancy::ports::TenantRepository;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::routes::admin::tenancy_console::forms::common::require_view;
use crate::routes::admin::tenancy_console::tenants::json;


pub async fn page<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let locale = crate::i18n::resolve_locale(&req);
    crate::routes::admin::operator_json_api::shell(
        &req, &ctx, cesauth_core::i18n::MessageKey::TenancyOverviewPageTitle, locale,
    ).await
}

/// `GET /admin/tenancy.json`: every number or none.
pub async fn page_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    let tenants = CloudflareTenantRepository::new(&ctx.env);
    match lookup::read(tenants.count_by_status().await) {
        Ok(counts) => json(&Overview::new(counts, role_allows(admin.role, AdminAction::ManageTenancy))),
        Err(r)     => r.respond(),
    }
}
