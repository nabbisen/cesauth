//! `GET/POST /admin/t/:slug/role_assignments/:id/delete` —
//! revoke a role assignment. Preview/confirm.
//!
//! What a person could not give, they cannot take away: the assignment's
//! scope must lie in this tenant (never `system`), and its role must be one
//! of `grantable_roles`.
//!
//! `user_id` rides on the query string (?user_id=...) — same
//! pattern as the system-admin equivalent, because the
//! repository does not expose `get_by_id` for assignments.

use cesauth_cf::authz::{CloudflareRoleAssignmentRepository, CloudflareRoleRepository};
use cesauth_cf::ports::repo::CloudflareUserRepository;
use cesauth_core::authz::ports::{RoleAssignmentRepository, RoleRepository};
use cesauth_core::authz::types::{PermissionCatalog, RoleAssignment, ScopeRef};
use cesauth_core::ports::repo::UserRepository;
use cesauth_core::ports::PortError;
use cesauth_core::i18n::{lookup, Locale, MessageKey};
use cesauth_core::types::User;
use cesauth_frontend::tenant_admin::forms::role_assignment_revoke::{form_page, preview_page, RevokeInput};
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup::{self, Refused};
use crate::audit::{self, EventKind};
use crate::routes::admin::auth;
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::{
    attach_csrf_cookie, confirmed, mint_csrf, parse_form, redirect_303, verify_csrf,
};
use crate::routes::admin::tenant_admin::gate;
use super::role_assignment_grant::{roles_of_the_granter, verify_scope_in_tenant};

async fn fetch_assignment(env: &worker::Env, user_id: &str, id: &str)
    -> std::result::Result<RoleAssignment, Refused>
{
    let repo = CloudflareRoleAssignmentRepository::new(env);
    let rows = lookup::read(repo.list_for_user(user_id).await)?;
    lookup::one(
        Ok::<_, PortError>(rows.into_iter().find(|a| a.id == id)),
        "assignment not found",
    )
}

async fn role_label(env: &worker::Env, role_id: &str) -> std::result::Result<String, Refused> {
    let roles = CloudflareRoleRepository::new(env);
    Ok(match lookup::read(roles.get(role_id).await)? {
        Some(r) => format!("{} ({})", r.display_name, r.slug),
        None    => role_id.to_owned(),
    })
}

async fn gate_and_load<D>(
    req: &Request,
    ctx: &RouteContext<D>,
) -> Result<std::result::Result<(cesauth_core::tenant_admin::TenantAdminContext, RoleAssignment, User, String, bool), Response>> {
    let principal = match auth::resolve_any_admin(req, &ctx.env).await? {
        Ok(p)     => p,
        Err(resp) => return Ok(Err(resp)),
    };
    let ctx_ta = match gate::resolve_or_respond(principal, ctx).await? {
        Ok(c)     => c,
        Err(resp) => return Ok(Err(resp)),
    };
    if let Err(resp) = gate::check_action(
        &ctx_ta,
        PermissionCatalog::ROLE_UNASSIGN,
        ScopeRef::Tenant { tenant_id: &ctx_ta.tenant.id },
        ctx,
    ).await? {
        return Ok(Err(resp));
    }

    let id = match ctx.param("id") {
        Some(s) => s.clone(),
        None    => return Ok(Err(Response::error("missing assignment id", 400)?)),
    };

    let url = req.url()?;
    let user_id = url.query_pairs()
        .find(|(k, _)| k == "user_id")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();

    if user_id.is_empty() {
        return Ok(Err(Response::error("missing user_id query parameter", 400)?));
    }

    // Defense in depth: the user must belong to this tenant.
    let users = CloudflareUserRepository::new(&ctx.env);
    let user = match lookup::one(users.find_by_id(&user_id).await, "user not found") {
        Ok(v)  => v,
        Err(r) => return Ok(Err(r.respond()?)),
    };
    if user.tenant_id != ctx_ta.tenant.id {
        return Ok(Err(Response::error(
            "user belongs to a different tenant", 403)?));
    }

    let assignment = match fetch_assignment(&ctx.env, &user_id, &id).await {
        Ok(a)  => a,
        Err(r) => return Ok(Err(r.respond()?)),
    };

    let grantable = match roles_of_the_granter(&ctx.env, &ctx_ta).await? {
        Ok(v)     => v,
        Err(resp) => return Ok(Err(resp)),
    };
    // The scope first: it refuses `system` and other tenants' targets,
    // whatever the role.
    let in_tenant = match verify_scope_in_tenant(&ctx.env, &assignment.scope, &ctx_ta.tenant.id).await {
        Ok(())                  => true,
        Err(r) if r.status < 500 => false,
        // A failed read is not a reason to say the person may not.
        Err(r)                  => return Ok(Err(r.respond()?)),
    };
    let revocable = in_tenant && grantable.iter().any(|r| r.id == assignment.role_id);

    let label = match role_label(&ctx.env, &assignment.role_id).await {
        Ok(v)  => v,
        Err(r) => return Ok(Err(r.respond()?)),
    };
    Ok(Ok((ctx_ta, assignment, user, label, revocable)))
}

/// **RFC 145 cycle 2.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`. Reuses
/// `gate_and_load` (the same opening `submit` below uses).
pub async fn form<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let (ctx_ta, assignment, user, label, revocable) = match gate_and_load(&req, &ctx).await? {
        Ok(t)     => t,
        Err(resp) => return Ok(resp),
    };
    revoke_form(&ctx_ta, &assignment, &user, &label, revocable)
}

/// The assignment with its "Preview revoke" button, or, for one this person
/// may not revoke, with the reason and no button.
fn revoke_form(
    ctx_ta:     &cesauth_core::tenant_admin::TenantAdminContext,
    assignment: &RoleAssignment,
    user:       &User,
    label:      &str,
    revocable:  bool,
) -> Result<Response> {
    let refusal = (!revocable).then(|| lookup(MessageKey::RoleRevokeRefused, Locale::En));
    let (csrf_token, csrf_cookie) = mint_csrf()?;
    let mut resp = render::html_response(|| form_page(
        &ctx_ta.principal, &ctx_ta.tenant,
        &RevokeInput {
            assignment,
            subject_user: user,
            role_label: label,
            error: refusal,
            csrf: &csrf_token,
        },
    ))?;
    attach_csrf_cookie(&mut resp, &csrf_cookie);
    Ok(if revocable { resp } else { resp.with_status(403) })
}

pub async fn submit<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let (ctx_ta, assignment, user, label, revocable) = match gate_and_load(&req, &ctx).await? {
        Ok(t)     => t,
        Err(resp) => return Ok(resp),
    };

    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let form = parse_form(&mut req).await?;
    if !verify_csrf(&form, &cookie_header) {
        return Response::error("Bad Request", 400);
    }
    // Before the preview and before deleting.
    if !revocable {
        return revoke_form(&ctx_ta, &assignment, &user, &label, revocable);
    }
    if !confirmed(&form) {
        let (csrf_token, csrf_cookie) = mint_csrf()?;
        let mut resp = render::html_response(|| preview_page(
            &ctx_ta.principal, &ctx_ta.tenant,
            &RevokeInput {
                assignment: &assignment,
                subject_user: &user,
                role_label: &label,
                error: None,
                csrf: &csrf_token,
            },
        ))?;
        attach_csrf_cookie(&mut resp, &csrf_cookie);
        return Ok(resp);
    }

    let assignments_repo = CloudflareRoleAssignmentRepository::new(&ctx.env);
    if let Err(e) = assignments_repo.delete(&assignment.id).await {
        worker::console_error!("role_assignment delete failed: {e:?}");
        return Response::error("storage error", 500);
    }

    audit::write_owned(
        &ctx.env, EventKind::RoleRevoked,
        Some(ctx_ta.principal.id.clone()), Some(assignment.id.clone()),
        Some(format!("via=tenant-admin,tenant={},user={},role={}",
            ctx_ta.tenant.id, user.id, assignment.role_id)),
    ).await.ok();

    redirect_303(&format!("/admin/t/{}/users/{}/role_assignments",
        ctx_ta.tenant.slug, user.id))
}
