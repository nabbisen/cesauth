//! Tenant-scoped membership remove handlers — three flavors.
//! One-step confirm: the GET renders the confirm page; the POST
//! removes (gated on `confirm=yes` so accidental form submission
//! doesn't go through).

use cesauth_cf::tenancy::{
    CloudflareGroupRepository, CloudflareMembershipRepository,
    CloudflareOrganizationRepository,
};
use cesauth_core::authz::types::{PermissionCatalog, ScopeRef};
use cesauth_core::tenancy::ports::{
    GroupRepository, MembershipRepository, OrganizationRepository,
};
use cesauth_core::tenancy::types::{Group, GroupParent, Organization};
use cesauth_core::tenant_admin::TenantAdminContext;
use cesauth_frontend::tenant_admin::forms::membership_remove as ui;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::audit::{self, EventKind};
use crate::routes::admin::auth;
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, confirmed, mint_csrf, parse_form, redirect_303, verify_csrf,
};
use crate::routes::admin::tenant_admin::gate;

// ---------------------------------------------------------------------
// Tenant membership
// ---------------------------------------------------------------------

/// **RFC 145 cycle 2.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`. Gated
/// identically to `submit_tenant` below. A membership that does not exist
/// is 404.
pub async fn confirm_tenant<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match auth::resolve_any_admin(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let ctx_ta = match gate::resolve_or_respond(principal, &ctx).await? {
        Ok(c) => c, Err(r) => return Ok(r),
    };
    if let Err(r) = gate::check_action(
        &ctx_ta, PermissionCatalog::TENANT_MEMBER_REMOVE,
        ScopeRef::Tenant { tenant_id: &ctx_ta.tenant.id }, &ctx,
    ).await? { return Ok(r); }

    let uid = match ctx.param("uid") {
        Some(s) => s.clone(),
        None    => return Response::error("missing user id", 400),
    };
    confirm_tenant_page(&ctx, &ctx_ta, &uid).await
}

/// The confirmation page, with the role read from the membership.
async fn confirm_tenant_page<D>(
    ctx: &RouteContext<D>, ctx_ta: &TenantAdminContext, uid: &str,
) -> Result<Response> {
    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    let found = memberships.get_tenant_membership(&ctx_ta.tenant.id, uid).await;
    let membership = match lookup::one(found, "membership not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| ui::for_tenant(
        &ctx_ta.principal, &ctx_ta.tenant, uid, membership.role, &csrf_token,
    ))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit_tenant<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match auth::resolve_any_admin(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let ctx_ta = match gate::resolve_or_respond(principal, &ctx).await? {
        Ok(c) => c, Err(r) => return Ok(r),
    };
    if let Err(r) = gate::check_action(
        &ctx_ta, PermissionCatalog::TENANT_MEMBER_REMOVE,
        ScopeRef::Tenant { tenant_id: &ctx_ta.tenant.id }, &ctx,
    ).await? { return Ok(r); }

    let uid = match ctx.param("uid") {
        Some(s) => s.clone(),
        None    => return Response::error("missing user id", 400),
    };
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    if !confirmed(&form) {
        return confirm_tenant_page(&ctx, &ctx_ta, &uid).await;
    }

    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    if let Err(e) = memberships.remove_tenant_membership(&ctx_ta.tenant.id, &uid).await {
        worker::console_error!("tenant membership remove failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::MembershipRemoved,
        Some(ctx_ta.principal.id.clone()),
        Some(format!("tenant:{}/user:{}", ctx_ta.tenant.id, uid)),
        Some(format!("via=tenant-admin,tenant={}", ctx_ta.tenant.id)),
    ).await.ok();

    redirect_303(&format!("/admin/t/{}", ctx_ta.tenant.slug))
}

// ---------------------------------------------------------------------
// Organization membership
// ---------------------------------------------------------------------

async fn gate_for_org<D>(
    req: &Request, ctx: &RouteContext<D>,
) -> Result<std::result::Result<(cesauth_core::tenant_admin::TenantAdminContext,
    cesauth_core::tenancy::types::Organization, String), Response>>
{
    let principal = match auth::resolve_any_admin(req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(Err(r)),
    };
    let ctx_ta = match gate::resolve_or_respond(principal, ctx).await? {
        Ok(c) => c, Err(r) => return Ok(Err(r)),
    };
    if let Err(r) = gate::check_action(
        &ctx_ta, PermissionCatalog::ORGANIZATION_MEMBER_REMOVE,
        ScopeRef::Tenant { tenant_id: &ctx_ta.tenant.id }, ctx,
    ).await? { return Ok(Err(r)); }

    let oid = match ctx.param("oid") {
        Some(s) => s.clone(),
        None    => return Ok(Err(Response::error("missing organization id", 400)?)),
    };
    let uid = match ctx.param("uid") {
        Some(s) => s.clone(),
        None    => return Ok(Err(Response::error("missing user id", 400)?)),
    };
    let orgs = CloudflareOrganizationRepository::new(&ctx.env);
    let org = match lookup::one(orgs.get(&oid).await, "organization not found") {
        Ok(v)  => v,
        Err(r) => return Ok(Err(r.respond()?)),
    };
    if org.tenant_id != ctx_ta.tenant.id {
        return Ok(Err(Response::error(
            "organization belongs to a different tenant", 403)?));
    }
    Ok(Ok((ctx_ta, org, uid)))
}

/// **RFC 145 cycle 2.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`. Reuses
/// `gate_for_org` (the same opening `submit_org` below uses).
pub async fn confirm_org<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let (ctx_ta, org, uid) = match gate_for_org(&req, &ctx).await? {
        Ok(t) => t, Err(r) => return Ok(r),
    };
    confirm_org_page(&ctx, &ctx_ta, &org, &uid).await
}

async fn confirm_org_page<D>(
    ctx: &RouteContext<D>, ctx_ta: &TenantAdminContext, org: &Organization, uid: &str,
) -> Result<Response> {
    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    let found = memberships.get_organization_membership(&org.id, uid).await;
    let membership = match lookup::one(found, "membership not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| ui::for_organization(
        &ctx_ta.principal, &ctx_ta.tenant, &org.id, &org.slug, uid, membership.role, &csrf_token,
    ))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit_org<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let (ctx_ta, org, uid) = match gate_for_org(&req, &ctx).await? {
        Ok(t) => t, Err(r) => return Ok(r),
    };
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    if !confirmed(&form) {
        return confirm_org_page(&ctx, &ctx_ta, &org, &uid).await;
    }

    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    if let Err(e) = memberships.remove_organization_membership(&org.id, &uid).await {
        worker::console_error!("org membership remove failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::MembershipRemoved,
        Some(ctx_ta.principal.id.clone()),
        Some(format!("organization:{}/user:{}", org.id, uid)),
        Some(format!("via=tenant-admin,tenant={}", ctx_ta.tenant.id)),
    ).await.ok();

    redirect_303(&format!("/admin/t/{}/organizations/{}", ctx_ta.tenant.slug, org.id))
}

// ---------------------------------------------------------------------
// Group membership
// ---------------------------------------------------------------------

async fn gate_for_group<D>(
    req: &Request, ctx: &RouteContext<D>,
) -> Result<std::result::Result<(cesauth_core::tenant_admin::TenantAdminContext,
    cesauth_core::tenancy::types::Group, String, String), Response>>
{
    let principal = match auth::resolve_any_admin(req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(Err(r)),
    };
    let ctx_ta = match gate::resolve_or_respond(principal, ctx).await? {
        Ok(c) => c, Err(r) => return Ok(Err(r)),
    };
    if let Err(r) = gate::check_action(
        &ctx_ta, PermissionCatalog::GROUP_MEMBER_REMOVE,
        ScopeRef::Tenant { tenant_id: &ctx_ta.tenant.id }, ctx,
    ).await? { return Ok(Err(r)); }

    let gid = match ctx.param("gid") {
        Some(s) => s.clone(),
        None    => return Ok(Err(Response::error("missing group id", 400)?)),
    };
    let uid = match ctx.param("uid") {
        Some(s) => s.clone(),
        None    => return Ok(Err(Response::error("missing user id", 400)?)),
    };
    let groups = CloudflareGroupRepository::new(&ctx.env);
    let group = match lookup::one(groups.get(&gid).await, "group not found") {
        Ok(v)  => v,
        Err(r) => return Ok(Err(r.respond()?)),
    };
    if group.tenant_id != ctx_ta.tenant.id {
        return Ok(Err(Response::error(
            "group belongs to a different tenant", 403)?));
    }
    let org_id = match &group.parent {
        GroupParent::Tenant => String::new(),
        GroupParent::Organization { organization_id } => organization_id.clone(),
    };
    Ok(Ok((ctx_ta, group, org_id, uid)))
}

/// **RFC 145 cycle 2.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`. Reuses
/// `gate_for_group` (the same opening `submit_group` below uses).
pub async fn confirm_group<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let (ctx_ta, group, org_id, uid) = match gate_for_group(&req, &ctx).await? {
        Ok(t) => t, Err(r) => return Ok(r),
    };
    confirm_group_page(&ctx, &ctx_ta, &group, &org_id, &uid).await
}

async fn confirm_group_page<D>(
    ctx: &RouteContext<D>, ctx_ta: &TenantAdminContext, group: &Group, org_id: &str, uid: &str,
) -> Result<Response> {
    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    let found = memberships.get_group_membership(&group.id, uid).await;
    if let Err(r) = lookup::one(found, "membership not found") {
        return r.respond();
    }
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| ui::for_group(
        &ctx_ta.principal, &ctx_ta.tenant, &group.id, &group.slug, org_id, uid, &csrf_token,
    ))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit_group<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let (ctx_ta, group, org_id, uid) = match gate_for_group(&req, &ctx).await? {
        Ok(t) => t, Err(r) => return Ok(r),
    };
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    if !confirmed(&form) {
        return confirm_group_page(&ctx, &ctx_ta, &group, &org_id, &uid).await;
    }

    let memberships = CloudflareMembershipRepository::new(&ctx.env);
    if let Err(e) = memberships.remove_group_membership(&group.id, &uid).await {
        worker::console_error!("group membership remove failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::MembershipRemoved,
        Some(ctx_ta.principal.id.clone()),
        Some(format!("group:{}/user:{}", group.id, uid)),
        Some(format!("via=tenant-admin,tenant={}", ctx_ta.tenant.id)),
    ).await.ok();

    let return_to = if org_id.is_empty() {
        format!("/admin/t/{}/organizations", ctx_ta.tenant.slug)
    } else {
        format!("/admin/t/{}/organizations/{}", ctx_ta.tenant.slug, org_id)
    };
    redirect_303(&return_to)
}
