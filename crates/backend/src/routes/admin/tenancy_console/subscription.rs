//! `GET /admin/tenancy/tenants/:tid/subscription/history` — append-only
//! subscription change log for one tenant.

use cesauth_cf::billing::{
    CloudflareSubscriptionHistoryRepository, CloudflareSubscriptionRepository,
};
use cesauth_cf::tenancy::CloudflareTenantRepository;
use cesauth_core::billing::ports::{SubscriptionHistoryRepository, SubscriptionRepository};
use cesauth_core::tenancy::ports::TenantRepository;
use cesauth_frontend::tenancy_console::subscription_history_page;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::require_view;

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
/// Read-only: `ViewTenancy`. 404 if the
/// tenant has no current subscription on file, matching the other
/// subscription routes' own behavior (`subscription_set_plan.rs`,
/// `subscription_set_status.rs`) rather than inventing a new policy for
/// the missing case.
pub async fn page<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };

    let tid = match ctx.param("tid") {
        Some(s) => s.clone(),
        None    => return Response::error("missing tenant id", 400),
    };
    let tenants = CloudflareTenantRepository::new(&ctx.env);
    let tenant = match lookup::one(tenants.get(&tid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    let subs = CloudflareSubscriptionRepository::new(&ctx.env);
    let current = match lookup::one(subs.current_for_tenant(&tid).await, "no subscription on file") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    let history_repo = CloudflareSubscriptionHistoryRepository::new(&ctx.env);
    let entries = match lookup::read(history_repo.list_for_subscription(&current.id).await) {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    render::html_response(|| subscription_history_page(&admin, &tenant.id, &tenant.slug, &entries))
}
