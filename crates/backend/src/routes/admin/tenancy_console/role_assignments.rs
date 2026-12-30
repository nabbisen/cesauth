//! `GET /admin/tenancy/users/:uid/role_assignments` — every role
//! assignment held by one user.

use cesauth_cf::authz::{CloudflareRoleAssignmentRepository, CloudflareRoleRepository};
use cesauth_core::authz::ports::{RoleAssignmentRepository, RoleRepository};
use cesauth_frontend::tenancy_console::role_assignments::UserRoleAssignmentsInput;
use cesauth_frontend::tenancy_console::user_role_assignments_page;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::require_view;

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
/// Read-only: `ViewTenancy`.
pub async fn page<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };

    let uid = match ctx.param("uid") {
        Some(s) => s.clone(),
        None    => return Response::error("missing user id", 400),
    };

    let assignments_repo = CloudflareRoleAssignmentRepository::new(&ctx.env);
    let assignments = match lookup::read(assignments_repo.list_for_user(&uid).await) {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    let roles_repo = CloudflareRoleRepository::new(&ctx.env);
    let mut seen = std::collections::HashSet::new();
    let mut role_labels: Vec<(String, String, String)> = Vec::new();
    for a in &assignments {
        if !seen.insert(a.role_id.clone()) { continue; }
        match lookup::read(roles_repo.get(&a.role_id).await) {
            Ok(Some(r)) => role_labels.push((r.id, r.slug, r.display_name)),
            // An assignment can outlive its role; the page shows the id.
            Ok(None)    => {}
            Err(r)      => return r.respond(),
        }
    }

    let input = UserRoleAssignmentsInput {
        user_id:     &uid,
        assignments: &assignments,
        role_labels: &role_labels,
    };
    render::html_response(|| user_role_assignments_page(&admin, &input))
}
