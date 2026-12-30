//! `GET/POST /admin/tenancy/role_assignments/:id/delete` — revoke a
//! role assignment with a one-step confirm.

use cesauth_cf::authz::{CloudflareRoleAssignmentRepository, CloudflareRoleRepository};
use cesauth_core::authz::ports::{RoleAssignmentRepository, RoleRepository};
use cesauth_core::authz::types::RoleAssignment;
use cesauth_core::ports::PortError;
use cesauth_frontend::tenancy_console::forms::role_assignment_delete::confirm_page;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup::{self, Refused};
use crate::audit::{self, EventKind};
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, confirmed, mint_csrf, parse_form, redirect_303, require_manage,
    verify_csrf,
};

/// Look up an assignment by id by walking `list_for_user(user_id)`.
/// This is the only entry point we have because the repository
/// does not expose `get_by_id` — assignment ids are not normally
/// addressable except via their owning user.
async fn fetch_assignment(
    env:     &worker::Env,
    user_id: &str,
    id:      &str,
) -> std::result::Result<RoleAssignment, Refused> {
    let repo = CloudflareRoleAssignmentRepository::new(env);
    let rows = lookup::read(repo.list_for_user(user_id).await)?;
    lookup::one(
        Ok::<_, PortError>(rows.into_iter().find(|a| a.id == id)),
        "assignment not found",
    )
}

/// Resolve a role's display name (used as page label for the
/// confirm screen). Best-effort: an unknown role id falls back to
/// the bare id.
async fn role_label(env: &worker::Env, role_id: &str) -> std::result::Result<String, Refused> {
    let roles = CloudflareRoleRepository::new(env);
    Ok(match lookup::read(roles.get(role_id).await)? {
        Some(r) => format!(
            "{name} (<code>{slug}</code>)",
            name = cesauth_frontend::escape(&r.display_name),
            slug = cesauth_frontend::escape(&r.slug),
        ),
        None => format!("<code>{}</code>", cesauth_frontend::escape(role_id)),
    })
}

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
/// `user_id` rides on the query string (`?user_id=...`) — same
/// pattern `tenant_admin::forms::role_assignment_revoke::form` uses,
/// because the repository has no `get_by_id` for assignments.
pub async fn confirm<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(id) = ctx.param("id").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };
    let url = req.url()?;
    let user_id = url.query_pairs()
        .find(|(k, _)| k == "user_id")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    if user_id.is_empty() {
        return Response::error("missing user_id query parameter", 400);
    }
    let assignment = match fetch_assignment(&ctx.env, &user_id, &id).await {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let label = match role_label(&ctx.env, &assignment.role_id).await {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| confirm_page(&principal, &user_id, &assignment, &label, &csrf_token))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(resp)
}

pub async fn submit<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match require_manage(&req, &ctx.env).await? {
        Ok(p) => p, Err(r) => return Ok(r),
    };
    let Some(id) = ctx.param("id").map(|s| s.to_owned()) else {
        return Response::error("not found", 404);
    };

    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    let user_id = form.get("user_id").cloned().unwrap_or_default();
    if user_id.is_empty() {
        return Response::error("user_id form field required", 400);
    }

    if !confirmed(&form) {
        // Bounce back to confirm page (defensive — operators might
        // reach the POST URL directly).
        let assignment = match fetch_assignment(&ctx.env, &user_id, &id).await {
            Ok(v)  => v,
            Err(r) => return r.respond(),
        };
        let label = match role_label(&ctx.env, &assignment.role_id).await {
            Ok(v)  => v,
            Err(r) => return r.respond(),
        };
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| confirm_page(&principal, &user_id, &assignment, &label, &csrf_token))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let repo = CloudflareRoleAssignmentRepository::new(&ctx.env);
    if let Err(e) = repo.delete(&id).await {
        worker::console_error!("role_assignment delete failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::RoleRevoked,
        Some(principal.id.clone()),
        Some(id.clone()),
        Some(format!("via=tenancy-console,user={user_id}")),
    ).await.ok();

    redirect_303(&format!("/admin/tenancy/users/{user_id}/role_assignments"))
}
