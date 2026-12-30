//! `GET /admin/tenancy/organizations/:oid` — single organization view.

use cesauth_cf::tenancy::{
    CloudflareGroupRepository, CloudflareMembershipRepository,
    CloudflareOrganizationRepository,
};
use cesauth_core::tenancy::ports::{
    GroupRepository, MembershipRepository, OrganizationRepository,
};
use cesauth_frontend::tenancy_console::organization_detail_page;
use cesauth_frontend::tenancy_console::organizations::OrganizationDetailInput;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::routes::admin::console::render;
use crate::routes::admin::tenancy_console::forms::common::require_view;

/// **RFC 145 cycle 3.** Used to return the Leptos shell with no
/// matching `app.rs` route — HTTP 200 rendering `<NotFound/>`.
/// Read-only: `ViewTenancy`, which every role has.
pub async fn page<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };

    let oid = match ctx.param("oid") {
        Some(s) => s.clone(),
        None    => return Response::error("missing organization id", 400),
    };
    let orgs = CloudflareOrganizationRepository::new(&ctx.env);
    let org = match lookup::one(orgs.get(&oid).await, "organization not found") {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    let groups_repo = CloudflareGroupRepository::new(&ctx.env);
    let groups = match lookup::read(groups_repo.list_for_organization(&org.id).await) {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let members_repo = CloudflareMembershipRepository::new(&ctx.env);
    let members = match lookup::read(members_repo.list_organization_members(&org.id).await) {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };

    render::html_response(|| organization_detail_page(&admin, &OrganizationDetailInput {
        organization: &org,
        groups:       &groups,
        members:      &members,
    }))
}
