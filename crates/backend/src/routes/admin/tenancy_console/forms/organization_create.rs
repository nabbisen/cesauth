//! `GET/POST /admin/tenancy/tenants/:tid/organizations/new` — organization create.

use cesauth_cf::tenancy::{CloudflareOrganizationRepository, CloudflareTenantRepository};
use cesauth_core::tenancy::ports::TenantRepository;
use cesauth_core::i18n::{lookup as lookup_text, Locale, MessageKey};
use cesauth_core::tenancy::service::create_organization;
use cesauth_core::tenancy::types::TenantStatus;
use cesauth_frontend::tenancy_console::forms::organization_create::organization_create_form;
use time::OffsetDateTime;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::audit::{self, EventKind};
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, mint_csrf, parse_form, redirect_303, require_manage, verify_csrf,
};
use crate::routes::api_v1::quota;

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
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| organization_create_form(&principal, &tenant, "", "", None, &csrf_token))?;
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
    let slug         = form.get("slug").cloned().unwrap_or_default();
    let display_name = form.get("display_name").cloned().unwrap_or_default();

    let tenants = CloudflareTenantRepository::new(&ctx.env);
    let tenant = match lookup::one(tenants.get(&tid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    if slug.trim().is_empty() || display_name.trim().is_empty() {
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| organization_create_form(
            &principal, &tenant, &slug, &display_name,
            Some("Slug and display name are required"), &csrf_token,
        ))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    // Plan-quota: max_organizations.
    let current = match lookup::read(quota::count_organizations(&ctx.env, &tid).await) {
        Ok(n)  => n,
        Err(r) => return r.respond(),
    };
    let checked = quota::check_quota(&ctx.env, &tid, "max_organizations", current).await;
    let outcome = match lookup::read(checked) {
        Ok(o)  => o,
        Err(r) => return r.respond(),
    };
    if let Some(_) = quota::into_response_if_exceeded(outcome) {
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| organization_create_form(
            &principal, &tenant, &slug, &display_name,
            Some("Quota exceeded — this tenant's plan does not allow more organizations"), &csrf_token,
        ))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let orgs = CloudflareOrganizationRepository::new(&ctx.env);
    let org = match create_organization(&tenants, &orgs, &tid, &slug, &display_name, now).await {
        Ok(o) => o,
        Err(e) => {
            let msg = match e {
                // `create_organization` answers Conflict for this too.
                cesauth_core::ports::PortError::Conflict
                    if tenant.status != TenantStatus::Active
                    => lookup_text(MessageKey::TenantNotActiveNothingCreated, Locale::En).to_owned(),
                cesauth_core::ports::PortError::Conflict
                    => "Slug already taken in this tenant".to_owned(),
                cesauth_core::ports::PortError::PreconditionFailed(m)
                    => m.to_owned(),
                _ => "Storage error".to_owned(),
            };
            let (csrf_token, csrf_cookie) = mint_csrf()?;
            let mut resp = render::html_response(|| organization_create_form(
                &principal, &tenant, &slug, &display_name, Some(&msg), &csrf_token,
            ))?;
            attach_csrf_cookie(&mut resp, &csrf_cookie);
            return Ok(resp);
        }
    };

    audit::write_owned(
        &ctx.env, EventKind::OrganizationCreated,
        Some(principal.id.clone()), Some(org.id.clone()),
        Some(format!("via=tenancy-console,tenant={tid},slug={}", org.slug)),
    ).await.ok();

    redirect_303(&format!("/admin/tenancy/organizations/{}", org.id))
}
