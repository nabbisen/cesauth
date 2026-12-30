//! Membership remove handlers (three variants).
//!
//! GET path renders the confirm page; POST commits if the form
//! carried `confirm=yes`. Otherwise POST re-renders the confirm
//! page (defensive against operators bookmarking the POST URL).

use cesauth_cf::tenancy::{
    CloudflareGroupRepository, CloudflareMembershipRepository,
    CloudflareOrganizationRepository, CloudflareTenantRepository,
};
use cesauth_core::tenancy::ports::{
    GroupRepository, MembershipRepository, OrganizationRepository, TenantRepository,
};
use cesauth_frontend::tenancy_console::forms::membership_remove as ui;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::audit::{self, EventKind};
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, confirmed, mint_csrf, parse_form, redirect_303, require_manage,
    verify_csrf,
};

// ----- Tenant membership -----

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`. The role
/// label is `"(unknown)"`, matching `submit_tenant`'s own non-confirmed
/// re-render — neither handler looks up the membership's actual role.
pub async fn confirm_tenant<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(tid) = ctx.param("tid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let Some(uid) = ctx.param("uid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let tenants = CloudflareTenantRepository::new(&ctx.env);
    let tenant = match lookup::one(tenants.get(&tid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| ui::for_tenant(&principal, &tenant.id, &tenant.slug, &uid, "(unknown)", &csrf_token))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit_tenant<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(tid) = ctx.param("tid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let Some(uid) = ctx.param("uid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }

    if !confirmed(&form) {
        // No confirm — bounce back to confirm page.
        let tenants = CloudflareTenantRepository::new(&ctx.env);
        let tenant = match lookup::one(tenants.get(&tid).await, "not found") {
            Ok(v)  => v,
            Err(r) => return r.respond(),
        };
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| ui::for_tenant(&principal, &tenant.id, &tenant.slug, &uid, "(unknown)", &csrf_token))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    if let Err(e) = memberships.remove_tenant_membership(&tid, &uid).await {
        worker::console_error!("tenant membership remove failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::MembershipRemoved,
        Some(principal.id.clone()),
        Some(format!("tenant:{tid}/user:{uid}")),
        Some("via=tenancy-console".to_owned()),
    ).await.ok();

    redirect_303(&format!("/admin/tenancy/tenants/{tid}"))
}

// ----- Organization membership -----

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
pub async fn confirm_org<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(oid) = ctx.param("oid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let Some(uid) = ctx.param("uid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let orgs = CloudflareOrganizationRepository::new(&ctx.env);
    let org = match lookup::one(orgs.get(&oid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| ui::for_organization(&principal, &org.id, &org.slug, &uid, "(unknown)", &csrf_token))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit_org<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(oid) = ctx.param("oid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let Some(uid) = ctx.param("uid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }

    if !confirmed(&form) {
        let orgs = CloudflareOrganizationRepository::new(&ctx.env);
        let org = match lookup::one(orgs.get(&oid).await, "not found") {
            Ok(v)  => v,
            Err(r) => return r.respond(),
        };
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| ui::for_organization(&principal, &org.id, &org.slug, &uid, "(unknown)", &csrf_token))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    if let Err(e) = memberships.remove_organization_membership(&oid, &uid).await {
        worker::console_error!("org membership remove failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::MembershipRemoved,
        Some(principal.id.clone()),
        Some(format!("organization:{oid}/user:{uid}")),
        Some("via=tenancy-console".to_owned()),
    ).await.ok();

    redirect_303(&format!("/admin/tenancy/organizations/{oid}"))
}

// ----- Group membership -----

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
pub async fn confirm_group<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(gid) = ctx.param("gid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let Some(uid) = ctx.param("uid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let groups = CloudflareGroupRepository::new(&ctx.env);
    let group = match lookup::one(groups.get(&gid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| ui::for_group(&principal, &group.id, &group.slug, &group.tenant_id, &uid, &csrf_token))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit_group<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(gid) = ctx.param("gid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let Some(uid) = ctx.param("uid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }

    let groups = CloudflareGroupRepository::new(&ctx.env);
    let group = match lookup::one(groups.get(&gid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    if !confirmed(&form) {
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| ui::for_group(&principal, &group.id, &group.slug, &group.tenant_id, &uid, &csrf_token))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    if let Err(e) = memberships.remove_group_membership(&gid, &uid).await {
        worker::console_error!("group membership remove failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::MembershipRemoved,
        Some(principal.id.clone()),
        Some(format!("group:{gid}/user:{uid}")),
        Some("via=tenancy-console".to_owned()),
    ).await.ok();

    redirect_303(&format!("/admin/tenancy/tenants/{}", group.tenant_id))
}
