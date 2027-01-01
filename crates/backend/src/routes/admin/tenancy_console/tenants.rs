//! The tenant list: `/admin/tenancy/tenants` and its `.json`.
//!
//! The list shows every tenant, deleted ones too: this console is where one
//! is restored (RFC 189 §3.4).

use cesauth_cf::tenancy::CloudflareTenantRepository;
use cesauth_core::admin::policy::role_allows;
use cesauth_core::admin::types::AdminAction;
use cesauth_core::tenancy::page::{Page, PAGE_READ};
use cesauth_core::tenancy::ports::TenantRepository;
use serde::Serialize;
use worker::{Request, Response, Result, RouteContext};

use crate::routes::admin::lookup;
use crate::routes::admin::tenancy_console::forms::common::require_view;


pub async fn page<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let locale = crate::i18n::resolve_locale(&req);
    crate::routes::admin::operator_json_api::shell(
        &req, &ctx, cesauth_core::i18n::MessageKey::TenancyTenantsPageTitle, locale,
    ).await
}

/// `GET /admin/tenancy/tenants.json?after=<slug>`
pub async fn page_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match require_view(&req, &ctx.env).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    let after = after_of(&req)?;
    let repo = CloudflareTenantRepository::new(&ctx.env);
    let rows = match lookup::read(repo.page(after.as_deref(), PAGE_READ).await) {
        Ok(v)  => v,
        Err(r) => return r.respond(),
    };
    let mut page = Page::cut(rows, |t| &t.slug);
    page.can_manage = Some(role_allows(admin.role, AdminAction::ManageTenancy));
    json(&page)
}

/// The key a list continues after, from `?after=`.
pub(super) fn after_of(req: &Request) -> Result<Option<String>> {
    Ok(req.url()?
        .query_pairs()
        .find(|(name, _)| name == "after")
        .map(|(_, key)| key.into_owned()))
}

/// Data of the console: never kept by a cache.
pub(super) fn json<T: Serialize>(value: &T) -> Result<Response> {
    let mut resp = Response::from_json(value)?;
    resp.headers_mut().set("cache-control", "no-store").ok();
    Ok(resp)
}
