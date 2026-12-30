//! `GET/POST /admin/tenancy/tenants/:tid/subscription/status`.

use cesauth_cf::billing::{
    CloudflareSubscriptionHistoryRepository, CloudflareSubscriptionRepository,
};
use cesauth_cf::tenancy::CloudflareTenantRepository;
use cesauth_core::billing::ports::{SubscriptionHistoryRepository, SubscriptionRepository};
use cesauth_core::billing::types::{SubscriptionHistoryEntry, SubscriptionStatus};
use cesauth_core::tenancy::ports::TenantRepository;
use cesauth_frontend::tenancy_console::forms::subscription_set_status::{confirm_page, form_page};
use time::OffsetDateTime;
use uuid::Uuid;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::audit::{self, EventKind};
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, confirmed, mint_csrf, parse_form, redirect_303, require_manage,
    verify_csrf,
};

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
pub async fn form<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(tid) = ctx.param("tid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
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
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| form_page(&principal, &tenant.id, &tenant.slug, &current, None, None, &csrf_token))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(tid) = ctx.param("tid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };

    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    let target = match form.get("status").map(String::as_str) {
        Some("active")    => SubscriptionStatus::Active,
        Some("past_due")  => SubscriptionStatus::PastDue,
        Some("cancelled") => SubscriptionStatus::Cancelled,
        Some("expired")   => SubscriptionStatus::Expired,
        _ => {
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
            let (csrf_token, csrf_cookie) = mint_csrf()?;
            let mut resp = render::html_response(|| form_page(
                &principal, &tenant.id, &tenant.slug, &current, None,
                Some("Choose a target status"), &csrf_token,
            ))?;
            attach_csrf_cookie(&mut resp, &csrf_cookie);
            return Ok(resp);
        }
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

    if !confirmed(&form) {
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| confirm_page(
            &principal, &tenant.id, &tenant.slug, &current, target, &csrf_token,
        ))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let now = OffsetDateTime::now_utc().unix_timestamp();
    if let Err(e) = subs.set_status(&current.id, target, now).await {
        worker::console_error!("subscription set_status failed: {e:?}");
        return Response::error("storage error", 500);
    }

    let history = CloudflareSubscriptionHistoryRepository::new(&ctx.env);
    history.append(&SubscriptionHistoryEntry {
        id:              Uuid::new_v4().to_string(),
        subscription_id: current.id.clone(),
        tenant_id:       tid.clone(),
        event:           "status_changed".to_owned(),
        from_plan_id:    None,
        to_plan_id:      None,
        from_status:     Some(current.status),
        to_status:       Some(target),
        actor:           principal.id.clone(),
        occurred_at:     now,
    }).await.ok();

    audit::write_owned(
        &ctx.env, EventKind::SubscriptionStatusChanged,
        Some(principal.id.clone()), Some(tid.clone()),
        Some(format!("via=tenancy-console,from={:?},to={:?}",
            current.status, target).to_lowercase()),
    ).await.ok();

    redirect_303(&format!("/admin/tenancy/tenants/{tid}"))
}
