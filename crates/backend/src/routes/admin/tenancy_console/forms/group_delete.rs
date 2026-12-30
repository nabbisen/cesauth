//! `GET/POST /admin/tenancy/groups/:gid/delete` — group soft delete.

use cesauth_cf::tenancy::CloudflareGroupRepository;
use cesauth_core::tenancy::ports::GroupRepository;
use cesauth_frontend::tenancy_console::forms::group_delete::confirm_page;
use time::OffsetDateTime;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::audit::{self, EventKind};
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, confirmed, mint_csrf, parse_form, redirect_303, require_manage,
    verify_csrf,
};
use cesauth_core::tenancy::types::GroupParent;

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
pub async fn confirm<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(gid) = ctx.param("gid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let groups = CloudflareGroupRepository::new(&ctx.env);
    let group = match lookup::one(groups.get(&gid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| confirm_page(&principal, &group, &csrf_token))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(gid) = ctx.param("gid").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };

    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    if !confirmed(&form) {
        // No confirm field; bounce back to the confirm page with a
        // fresh token -- the one just consumed must not be reused.
        let groups = CloudflareGroupRepository::new(&ctx.env);
        let group = match lookup::one(groups.get(&gid).await, "not found") {
            Ok(v)  => v,
            Err(r) => return r.respond(),
        };
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| confirm_page(&principal, &group, &csrf_token))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let groups = CloudflareGroupRepository::new(&ctx.env);
    let group = match lookup::one(groups.get(&gid).await, "not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    let now = OffsetDateTime::now_utc().unix_timestamp();
    if let Err(e) = groups.delete(&gid, now).await {
        worker::console_error!("group delete failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::GroupDeleted,
        Some(principal.id.clone()), Some(gid.clone()),
        Some(format!("via=tenancy-console,slug={}", group.slug)),
    ).await.ok();

    // Bounce back to whichever parent the group lived under.
    match group.parent {
        GroupParent::Tenant =>
            redirect_303(&format!("/admin/tenancy/tenants/{}", group.tenant_id)),
        GroupParent::Organization { organization_id } =>
            redirect_303(&format!("/admin/tenancy/organizations/{organization_id}")),
    }
}
