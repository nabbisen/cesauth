//! Admin principal resolution + role-check helpers.
//!
//! This module is the single place every admin handler goes through to
//! turn an `Authorization: Bearer ...` header into an
//! [`AdminPrincipal`]. The role-gate function
//! [`ensure_role_allows`] turns a missing capability into a 403 in one
//! line.
//!
//! A handler chooses one of two doors, and the name says which:
//!
//! - [`resolve_system_admin`] (and its header-only form) for every
//!   system-wide route. A token bound to a tenant user is refused here,
//!   whatever its role (ADR-003).
//! - [`resolve_any_admin`] only under `/admin/t/:slug/`, where
//!   `tenant_admin::gate` checks that the user belongs to the tenant.
//!
//! Why a wrapper here and not directly in each handler: the legacy
//! `create_user` / `revoke_session` handlers (pre-0.3) spelled the
//! bearer-compare inline with `ADMIN_API_KEY`. In v0.3 we centralize so
//! that adding a role means editing one file, not nineteen.
//!
//! The resolver itself is [`CloudflareAdminPrincipalResolver`] from the
//! CF adapter crate. It knows the `ADMIN_API_KEY` bootstrap path (fresh
//! deploy without rows in `admin_tokens`) and falls back to the SHA-256
//! lookup.

use cesauth_cf::admin::CloudflareAdminPrincipalResolver;
use cesauth_core::admin::policy::role_allows;
use cesauth_core::admin::ports::{AdminPrincipalResolver, AuthFailure};
use cesauth_core::admin::types::{AdminAction, AdminPrincipal};
use cesauth_core::ports::PortError;
use time::OffsetDateTime;
use worker::{Env, Request, Response, Result};

use crate::audit::{self, EventKind};

/// Name of the httpOnly cookie that carries the admin bearer token for
/// browser sessions.  The Leptos CSR shell sets this cookie when the
/// operator visits `GET /admin/login?token=<bearer>`.  Once set, the
/// browser includes it automatically on every `/admin/*` request, so
/// the Leptos components do not need to manage tokens explicitly.
pub const ADMIN_TOKEN_COOKIE: &str = "__Host-cesauth_admin";

/// Extract the bearer token from either:
///   1. `Authorization: Bearer ...` header (API clients / curl)
///   2. `__Host-cesauth_admin` httpOnly cookie (browser Leptos session)
///
/// The cookie path is restricted to `/admin/*`; the `__Host-` prefix
/// requires `Secure`, `Path=/`, no `Domain`.  httpOnly prevents JS
/// from reading it.
fn bearer_header(req: &Request) -> Option<String> {
    let header = req.headers().get("authorization").ok().flatten()?;
    let stripped = header.strip_prefix("Bearer ")?;
    if stripped.is_empty() { return None; }
    Some(stripped.to_owned())
}

fn bearer(req: &Request) -> Option<String> {
    // 1. Try the Authorization header first (API callers).
    if let Some(tok) = bearer_header(req) {
        return Some(tok);
    }
    // 2. Fall back to the admin cookie (browser Leptos clients).
    let cookie_header = req.headers().get("cookie").ok().flatten()?;
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix(ADMIN_TOKEN_COOKIE) {
            if let Some(val) = val.strip_prefix('=') {
                if !val.is_empty() {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

/// `AuthFailure` reason string for the `AdminLoginFailed` audit event.
/// `None` when nobody failed to sign in: the token could not be checked.
fn failure_reason(f: AuthFailure) -> Option<&'static str> {
    match f {
        AuthFailure::MissingBearer    => Some("missing_bearer"),
        AuthFailure::UnknownToken     => Some("unknown_token"),
        AuthFailure::DisabledToken    => Some("disabled_token"),
        AuthFailure::InsufficientRole => Some("insufficient_role"),
        AuthFailure::Unavailable      => None,
    }
}

/// What a token that did not resolve leads to: a failed sign-in in the audit
/// log, or the cause of the failure in the server log. `pub(crate)` for
/// `admin_login.rs`, which resolves a token that is not yet on the request.
pub(crate) async fn refuse_token(env: &Env, e: PortError) -> AuthFailure {
    let cause = format!("{e:?}");
    let f = AuthFailure::from(e);
    match failure_reason(f) {
        Some(reason) => {
            audit::write_owned(env, EventKind::AdminLoginFailed, None, None, Some(reason.into()))
                .await.ok();
        }
        None => worker::console_error!("admin token could not be checked: {cause}"),
    }
    f
}

/// Resolve an already-extracted bearer (or its absence) to an
/// [`AdminPrincipal`], auditing `AdminLoginFailed` on every non-success
/// path — shared by [`resolve_from_request`] (header-or-cookie) and
/// [`resolve_from_request_header_only`] (header-only, RFC 152 half C),
/// which differ only in how they extract `tok` before calling this.
async fn resolve_bearer(
    tok: Option<String>,
    env: &Env,
) -> std::result::Result<AdminPrincipal, AuthFailure> {
    let Some(tok) = tok else {
        audit::write_owned(
            env, EventKind::AdminLoginFailed, None, None,
            Some("missing_bearer".into()),
        ).await.ok();
        return Err(AuthFailure::MissingBearer);
    };

    let resolver = CloudflareAdminPrincipalResolver::new(env);
    match resolver.resolve(&tok).await {
        Ok(p) => {
            // Touch `last_used_at`. Best-effort - a touch failure must
            // not block the request.
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let _ = resolver.touch_last_used(&p.id, now).await;
            Ok(p)
        }
        Err(e) => Err(refuse_token(env, e).await),
    }
}

/// Try to resolve the request's bearer to an [`AdminPrincipal`],
/// reading `Authorization` first and falling back to the
/// `__Host-cesauth_admin` cookie for browser clients.
///
/// Logs a `AdminLoginFailed` audit event on any non-success path so
/// operators can spot bearer-guessing from the audit log (§13).
async fn resolve_from_request(
    req: &Request,
    env: &Env,
) -> std::result::Result<AdminPrincipal, AuthFailure> {
    resolve_bearer(bearer(req), env).await
}

/// **RFC 152 half C.** Same resolution as [`resolve_from_request`], but
/// reads ONLY the `Authorization: Bearer ...` header — no cookie
/// fallback. For routes whose only documented caller is a bearer-header
/// API client (`curl`, not a browser): the admin cookie is what makes
/// CSRF possible in the first place, so removing it as an accepted
/// credential on these routes removes the need for a double-submit
/// token, rather than adding one as ceremony around a caller that has
/// no cookie jar to carry it in.
async fn resolve_from_request_header_only(
    req: &Request,
    env: &Env,
) -> std::result::Result<AdminPrincipal, AuthFailure> {
    resolve_bearer(bearer_header(req), env).await
}

/// Returns `Ok(())` iff `principal` may perform `action`. Emits a
/// `forbidden` [`Response`] otherwise; the caller should `return` that
/// response directly.
pub fn ensure_role_allows(
    principal: &AdminPrincipal,
    action:    AdminAction,
) -> std::result::Result<(), Response> {
    if role_allows(principal.role, action) {
        Ok(())
    } else {
        Err(forbidden_response(AuthFailure::InsufficientRole))
    }
}

/// Missing / disabled / unknown bearer -> 401. Insufficient role -> 403.
/// The token could not be checked -> 503.
fn failure_status(f: AuthFailure) -> u16 {
    match f {
        AuthFailure::MissingBearer
        | AuthFailure::UnknownToken
        | AuthFailure::DisabledToken    => 401,
        AuthFailure::InsufficientRole   => 403,
        AuthFailure::Unavailable        => 503,
    }
}

/// Render the canonical response for an [`AuthFailure`]. A 401 carries
/// `WWW-Authenticate: Bearer` so browser clients present a login prompt.
pub fn forbidden_response(f: AuthFailure) -> Response {
    let status = failure_status(f);
    let mut resp = Response::error(f.message(), status)
        .unwrap_or_else(|_| Response::empty().unwrap().with_status(status));
    let h = resp.headers_mut();
    let _ = h.set("cache-control", "no-store");
    if status == 401 {
        let _ = h.set("www-authenticate", "Bearer realm=\"cesauth-admin\"");
    }
    resp
}

/// Resolve the admin for a **system-wide** route: `/admin/console/*`,
/// `/admin/tenancy/*`, `/admin/users`, `/admin/sessions/*` and the admin
/// part of `/api/v1/*`. A token bound to a tenant user gets 403.
pub async fn resolve_system_admin(req: &Request, env: &Env) -> Result<std::result::Result<AdminPrincipal, Response>> {
    match resolve_from_request(req, env).await {
        Ok(p)  => Ok(system_only(p)),
        Err(f) => Ok(Err(forbidden_response(f))),
    }
}

/// **RFC 152 half C.** Header-only counterpart of [`resolve_system_admin`] —
/// see [`resolve_from_request_header_only`].
pub async fn resolve_system_admin_header_only(req: &Request, env: &Env) -> Result<std::result::Result<AdminPrincipal, Response>> {
    match resolve_from_request_header_only(req, env).await {
        Ok(p)  => Ok(system_only(p)),
        Err(f) => Ok(Err(forbidden_response(f))),
    }
}

/// Resolve an admin of **either kind**. Only for `/admin/t/:slug/*`: the
/// caller must pass the principal to `tenant_admin::gate`, which checks
/// the tenant. Anywhere else, use [`resolve_system_admin`].
pub async fn resolve_any_admin(req: &Request, env: &Env) -> Result<std::result::Result<AdminPrincipal, Response>> {
    match resolve_from_request(req, env).await {
        Ok(p)  => Ok(Ok(p)),
        Err(f) => Ok(Err(forbidden_response(f))),
    }
}

/// Body of the 403 a tenant user's token gets on a system-wide route.
const TENANT_TOKEN_REFUSED: &str =
    "this admin token belongs to a tenant user; it works only under /admin/t/<your-tenant>/";

fn system_only(principal: AdminPrincipal) -> std::result::Result<AdminPrincipal, Response> {
    if principal.is_system_admin() {
        return Ok(principal);
    }
    let mut resp = Response::error(TENANT_TOKEN_REFUSED, 403)
        .unwrap_or_else(|_| Response::empty().unwrap().with_status(403));
    let _ = resp.headers_mut().set("cache-control", "no-store");
    Err(resp)
}

// ─── RFC 100: Auth boilerplate macros ────────────────────────────────────

/// Resolve the system-admin principal and enforce a required `AdminAction`.
///
/// Expands to two statements that early-return on failure:
/// 1. Bearer-token resolution via `auth::resolve_system_admin`
/// 2. Role-level gate via `auth::ensure_role_allows`
///
/// On success, binds the resolved `AdminPrincipal` to `$principal`.
///
/// # Example
/// ```ignore
/// pub async fn list_tokens<D>(req: Request, ctx: RouteContext<D>) -> worker::Result<Response> {
///     require_system_admin!(req, ctx, principal, AdminAction::ViewConsole);
///     // use `principal` here
/// }
/// ```
#[macro_export]
macro_rules! require_system_admin {
    ($req:expr, $ctx:expr, $principal:ident, $action:expr) => {
        let $principal = match $crate::routes::admin::auth::resolve_system_admin(&$req, &$ctx.env).await? {
            Ok(p)  => p,
            Err(r) => return Ok(r),
        };
        if let Err(r) = $crate::routes::admin::auth::ensure_role_allows(&$principal, $action) {
            return Ok(r);
        }
    };
}

/// Resolve a tenant-admin context and enforce a read permission.
///
/// Expands to three statements that early-return on failure:
/// 1. Bearer-token resolution
/// 2. Tenant-gate resolution (`resolve_tenant_admin`)
/// 3. Permission check (`check_read`)
///
/// On success, binds the `TenantAdminContext` to `$ctx_ta`.
///
/// # Example
/// ```ignore
/// pub async fn overview<D>(req: Request, ctx: RouteContext<D>) -> worker::Result<Response> {
///     require_tenant_admin_read!(req, ctx, ctx_ta, PermissionCatalog::TENANT_READ);
///     // use `ctx_ta` here
/// }
/// ```
#[macro_export]
macro_rules! require_tenant_admin_read {
    ($req:expr, $ctx:expr, $ctx_ta:ident, $permission:expr) => {
        let _principal_ta = match $crate::routes::admin::auth::resolve_any_admin(&$req, &$ctx.env).await? {
            Ok(p)  => p,
            Err(r) => return Ok(r),
        };
        let $ctx_ta = match $crate::routes::admin::tenant_admin::gate::resolve_or_respond(_principal_ta, &$ctx).await? {
            Ok(c)  => c,
            Err(r) => return Ok(r),
        };
        if let Err(r) = $crate::routes::admin::tenant_admin::gate::check_read(&$ctx_ta, $permission, &$ctx).await? {
            return Ok(r);
        }
    };
}

#[cfg(test)]
mod tests;
