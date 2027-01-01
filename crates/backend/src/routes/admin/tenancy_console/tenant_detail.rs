//! The tenant page: `/admin/tenancy/tenants/:tid` and what it reads.
//!
//! The page reads the tenant and its subscription from `detail.json`, and its
//! organizations, groups and members from one address each, a page at a time,
//! so that one list can fail without emptying the page (RFC 189 §3.5). All of
//! them answer 404 for a tenant that does not exist and 500 for a read that
//! failed.

use cesauth_cf::billing::{CloudflarePlanRepository, CloudflareSubscriptionRepository};
use cesauth_cf::tenancy::{
    CloudflareGroupRepository, CloudflareMembershipRepository,
    CloudflareOrganizationRepository, CloudflareTenantRepository,
};
use cesauth_core::admin::policy::role_allows;
use cesauth_core::admin::types::{AdminAction, AdminPrincipal};
use cesauth_core::billing::ports::{PlanRepository, SubscriptionRepository};
use cesauth_core::tenancy::console::{PlanName, SubscriptionView, TenantDetail};
use cesauth_core::tenancy::page::{Page, PAGE_READ};
use cesauth_core::tenancy::ports::{
    GroupRepository, MembershipRepository, OrganizationRepository, TenantRepository,
};
use cesauth_core::tenancy::types::Tenant;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup::{self, Refused};
use crate::routes::admin::tenancy_console::forms::common::require_view;
use crate::routes::admin::tenancy_console::tenants::{after_of, json};
use crate::routes::api_v1::quota;


pub async fn page<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let locale = crate::i18n::resolve_locale(&req);
    crate::routes::admin::operator_json_api::shell(
        &req, &ctx, cesauth_core::i18n::MessageKey::TenancyTenantDetailPageTitle, locale,
    ).await
}

/// `GET /admin/tenancy/tenants/:tid/detail.json`
pub async fn page_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    let tenant = match tenant_of(&ctx).await {
        Ok(t)  => t,
        Err(r) => return r.respond(),
    };
    match detail(&ctx, &admin, tenant).await {
        Ok(d)  => json(&d),
        Err(r) => r.respond(),
    }
}

async fn detail<D>(
    ctx: &RouteContext<D>, admin: &AdminPrincipal, tenant: Tenant,
) -> std::result::Result<TenantDetail, Refused> {
    let home_users = lookup::read(quota::count_users(&ctx.env, &tenant.id).await)?;
    let subscriptions = CloudflareSubscriptionRepository::new(&ctx.env);
    let subscription = match lookup::read(subscriptions.current_for_tenant(&tenant.id).await)? {
        None => None,
        Some(subscription) => {
            let plans = CloudflarePlanRepository::new(&ctx.env);
            // A subscription whose plan is missing is broken data, not a
            // tenant without a subscription.
            let plan = lookup::read(
                lookup::read(plans.get(&subscription.plan_id).await)?
                    .ok_or("a subscription names a plan that does not exist"),
            )?;
            Some(SubscriptionView {
                subscription,
                plan: PlanName { slug: plan.slug, display_name: plan.display_name },
            })
        }
    };
    Ok(TenantDetail {
        tenant,
        home_users,
        subscription,
        can_manage: role_allows(admin.role, AdminAction::ManageTenancy),
    })
}

/// `GET /admin/tenancy/tenants/:tid/organizations.json?after=<slug>`
pub async fn organizations_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let _admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    let after = after_of(&req)?;
    let tenant = match tenant_of(&ctx).await {
        Ok(t)  => t,
        Err(r) => return r.respond(),
    };
    let repo = CloudflareOrganizationRepository::new(&ctx.env);
    match lookup::read(repo.page_for_tenant(&tenant.id, after.as_deref(), PAGE_READ).await) {
        Ok(rows) => json(&Page::cut(rows, |o| &o.slug)),
        Err(r)   => r.respond(),
    }
}

/// `GET /admin/tenancy/tenants/:tid/groups.json?after=<slug>`: the groups
/// directly under the tenant.
pub async fn groups_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let _admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    let after = after_of(&req)?;
    let tenant = match tenant_of(&ctx).await {
        Ok(t)  => t,
        Err(r) => return r.respond(),
    };
    let repo = CloudflareGroupRepository::new(&ctx.env);
    match lookup::read(repo.page_tenant_scoped(&tenant.id, after.as_deref(), PAGE_READ).await) {
        Ok(rows) => json(&Page::cut(rows, |g| &g.slug)),
        Err(r)   => r.respond(),
    }
}

/// `GET /admin/tenancy/tenants/:tid/members.json?after=<user id>`
pub async fn members_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let _admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    let after = after_of(&req)?;
    let tenant = match tenant_of(&ctx).await {
        Ok(t)  => t,
        Err(r) => return r.respond(),
    };
    let repo = CloudflareMembershipRepository::new(&ctx.env);
    match lookup::read(repo.page_tenant_members(&tenant.id, after.as_deref(), PAGE_READ).await) {
        Ok(rows) => json(&Page::cut(rows, |m| &m.user_id)),
        Err(r)   => r.respond(),
    }
}

/// The tenant of the address: 404 if there is none.
async fn tenant_of<D>(ctx: &RouteContext<D>) -> std::result::Result<Tenant, Refused> {
    let id = ctx.param("tid").map(String::as_str).unwrap_or_default();
    lookup::one(CloudflareTenantRepository::new(&ctx.env).get(id).await, "not found")
}
