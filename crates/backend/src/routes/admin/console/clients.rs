//! `/admin/console/clients` — **RFC 141**: register, list, update, rotate
//! the secret of, and delete OIDC clients, without hand-written SQL.
//!
//! | Route | What it does |
//! |---|---|
//! | `GET  /admin/console/clients` | the Leptos shell (console screen, RFC 141 cycle 2) |
//! | `GET  /admin/console/clients.json` | `{"clients": [...], "csrf_token": "..."}` — every registered client (never a secret) plus a fresh token the screen's write actions send as `X-CSRF-Token` |
//! | `POST /admin/console/clients` | create. Mints a secret for a confidential client, returned exactly once |
//! | `POST /admin/console/clients/:id` | update the mutable fields (`name`, `redirect_uris`, `allowed_scopes`, `audience`, and — C1-141 — `token_auth_method`, within the client's unchangeable `client_type`) |
//! | `POST /admin/console/clients/:id/rotate-secret` | mint a new secret, returned exactly once |
//! | `POST /admin/console/clients/:id/delete` | hard delete (RFC 141 §4) |
//!
//! Every handler is gated on `AdminAction::ViewClients` (read) or
//! `AdminAction::ManageClients` (write) — the same tier as
//! `ViewTenancy`/`ManageTenancy`.
//!
//! **CSRF (RFC 141 cycle 2).** These four write routes require the
//! `X-CSRF-Token` request header, matched against the `__Host-cesauth-csrf`
//! cookie (`crate::csrf::verify_csrf_header`) — **not** the reasoning this
//! doc used to give. That reasoning — "a cross-origin page cannot silently
//! issue a cross-origin `application/json` POST, because the browser's CORS
//! preflight blocks it" — is **false**: `worker::Request::json()` parses the
//! body regardless of `Content-Type`, and none of these handlers ever
//! checked the header. Verified live against `wrangler dev`: a `POST
//! /admin/console/clients` with `content-type: text/plain` and the same
//! JSON body as an `application/json` request returned the identical `id is
//! required` either way — `text/plain` is CORS-safelisted, so no preflight
//! occurs, and the body was parsed both times. Before this cycle the admin
//! cookie's `SameSite=Strict` was the only thing protecting these routes.
//! Three other route groups (`/webauthn/*`, `/me/security/delete-account`,
//! `/api/v1/anonymous/*`) still carry the same false `N/A (JSON)` reasoning
//! this doc once did — confirmed none of them checks `Content-Type` either
//! — and are RFC 152 half D's scope, not fixed here: this cycle gives a
//! browser caller to exactly these four routes (the new screen), the other
//! seven have none yet.
//!
//! The header requirement alone is already a complete defence: a cross-site
//! `<form>` can't set it, and a cross-site `fetch()` that tries triggers a
//! preflight this deployment never grants. The cookie comparison on top is
//! double-submit, same as the form-field check everywhere else in this
//! crate — see `crate::csrf::verify_csrf_header`'s own doc.
//!
//! **The secret appears in exactly one field, in exactly two responses**
//! (`create`'s and `rotate_secret`'s), via `RawSecret::expose()`. No other
//! handler here reads it; the list/update/delete responses serialize
//! `OidcClient` directly, which has no secret-bearing field at all.

use cesauth_cf::ports::repo::CloudflareClientRepository;
use cesauth_core::admin::types::AdminAction;
use cesauth_core::ports::repo::ClientRepository;
use cesauth_core::service::clients::{self, ClientOpError, ClientUpdate, NewClient};
use cesauth_core::types::{ClientId, ClientType, TokenAuthMethod};
use serde::Deserialize;
use worker::{Request, Response, Result, RouteContext};

use crate::audit::{self, EventKind};
use crate::csrf;
use crate::routes::admin::auth;

fn client_type_str(t: ClientType) -> &'static str {
    match t {
        ClientType::Public       => "public",
        ClientType::Confidential => "confidential",
    }
}

/// Map a `ClientOpError` to the response the route returns. `Validation`
/// and `NotConfidential` are the caller's fault (400); the rest are the
/// usual storage-outcome mapping used elsewhere in this crate.
fn op_error_response(e: ClientOpError) -> Result<Response> {
    match e {
        ClientOpError::Validation(v) => {
            let mut r = Response::from_json(&serde_json::json!({ "error": v.to_string() }))?;
            let _ = r.headers_mut().set("cache-control", "no-store");
            Ok(r.with_status(400))
        }
        ClientOpError::NotConfidential => {
            let mut r = Response::from_json(&serde_json::json!({
                "error": "client is public; it has no secret to rotate",
            }))?;
            let _ = r.headers_mut().set("cache-control", "no-store");
            Ok(r.with_status(400))
        }
        ClientOpError::NotFound => Response::error("unknown client", 404),
        ClientOpError::Conflict => Response::error("a client with that id already exists", 409),
        ClientOpError::Internal => Response::error("storage error", 500),
    }
}

// -------------------------------------------------------------------------
// GET /admin/console/clients
// -------------------------------------------------------------------------

pub async fn list<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let locale = crate::i18n::resolve_locale(&req);
    crate::routes::admin::operator_json_api::shell(
        &req, &ctx, cesauth_core::i18n::MessageKey::OidcClientsTitle, locale,
    ).await
}

// -------------------------------------------------------------------------
// GET /admin/console/clients.json
// -------------------------------------------------------------------------

pub async fn list_json<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let admin = match crate::routes::admin::operator_json_api::resolve_admin(&req, &ctx).await? {
        Ok(a)  => a,
        Err(r) => return Ok(r),
    };
    if let Err(r) = auth::ensure_role_allows(&admin, AdminAction::ViewClients) {
        return Ok(r);
    }

    let repo = CloudflareClientRepository::new(&ctx.env);
    let list = match clients::list_clients(&repo).await {
        Ok(l)  => l,
        Err(e) => return op_error_response(e),
    };

    // RFC 141 cycle 2: bundles a fresh CSRF token with the real list data
    // in one response, the way `sessions.rs`'s `SessionsResponse` already
    // does — not a second fetch to a separate `.json` endpoint, and not
    // `operator_json_api::csrf_json()` directly, since that builds a
    // complete `{ csrf_token }`-only `Response` with nothing to merge a
    // `clients` array into.
    let csrf_token = csrf::mint()
        .map_err(|_| worker::Error::RustError("csrf rng failed".into()))?;
    let set_cookie = csrf::set_cookie_header(&csrf_token);

    let mut resp = Response::from_json(&serde_json::json!({
        "clients": list,
        "csrf_token": csrf_token,
    }))?;
    resp.headers_mut().append("set-cookie", &set_cookie).ok();
    let _ = resp.headers_mut().set("cache-control", "no-store");
    Ok(resp)
}

// -------------------------------------------------------------------------
// POST /admin/console/clients
// -------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
struct CreateClientBody {
    id:                 Option<String>,
    name:               Option<String>,
    client_type:        Option<String>,
    redirect_uris:      Option<Vec<String>>,
    allowed_scopes:     Option<Vec<String>>,
    token_auth_method:  Option<String>,
    audience:           Option<String>,
}

fn parse_client_type(s: Option<&str>) -> std::result::Result<ClientType, &'static str> {
    match s {
        Some("public")       => Ok(ClientType::Public),
        Some("confidential") => Ok(ClientType::Confidential),
        _ => Err("client_type must be 'public' or 'confidential'"),
    }
}

fn parse_token_auth_method(s: Option<&str>) -> std::result::Result<TokenAuthMethod, &'static str> {
    match s {
        Some("none")                => Ok(TokenAuthMethod::None),
        Some("client_secret_basic") => Ok(TokenAuthMethod::ClientSecretBasic),
        Some("client_secret_post")  => Ok(TokenAuthMethod::ClientSecretPost),
        _ => Err("token_auth_method must be 'none', 'client_secret_basic', or 'client_secret_post'"),
    }
}

pub async fn create<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match auth::resolve_system_admin(&req, &ctx.env).await? {
        Ok(p)  => p,
        Err(r) => return Ok(r),
    };
    if let Err(r) = auth::ensure_role_allows(&principal, AdminAction::ManageClients) {
        return Ok(r);
    }
    let csrf_header = req.headers().get(csrf::CSRF_HEADER_NAME).ok().flatten();
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    if !csrf::verify_csrf_header(csrf_header.as_deref(), &cookie_header) {
        return Response::error("missing or invalid CSRF token", 400);
    }

    let body: CreateClientBody = match req.json().await {
        Ok(b)  => b,
        Err(_) => return Response::error("invalid JSON body", 400),
    };

    let Some(raw_id) = body.id.as_deref().filter(|s| !s.is_empty()) else {
        return Response::error("id is required", 400);
    };
    // RFC 116: shape-validate the operator-supplied id at the boundary,
    // same rule as every other attacker/operator-controlled identifier.
    // `OidcClient.id` itself is still the plain `Id` (`String`) — RFC 116
    // has not migrated that field — so only the parse, not the type, is
    // adopted here.
    let id = match ClientId::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return Response::error(format!("id: {e}"), 400),
    };
    let client_type = match parse_client_type(body.client_type.as_deref()) {
        Ok(t)  => t,
        Err(e) => return Response::error(e, 400),
    };
    let token_auth_method = match parse_token_auth_method(body.token_auth_method.as_deref()) {
        Ok(m)  => m,
        Err(e) => return Response::error(e, 400),
    };

    let new = NewClient {
        id:                id.as_str().to_owned(),
        name:              body.name.unwrap_or_default(),
        client_type,
        redirect_uris:     body.redirect_uris.unwrap_or_default(),
        allowed_scopes:    body.allowed_scopes.unwrap_or_default(),
        token_auth_method,
        audience:          body.audience.filter(|s| !s.is_empty()),
        created_at:        time::OffsetDateTime::now_utc().unix_timestamp(),
    };

    let repo = CloudflareClientRepository::new(&ctx.env);
    match clients::register_client(&repo, new).await {
        Ok(registered) => {
            audit::write_owned(
                &ctx.env, EventKind::AdminClientCreated,
                Some(principal.id.clone()), Some(registered.client.id.clone()),
                Some(format!("client_type={}", client_type_str(registered.client.client_type))),
            ).await.ok();

            let mut body = serde_json::json!({ "client": registered.client });
            // RFC 141 §4.2/§6.1: the one place the plaintext is ever read.
            if let Some(secret) = &registered.secret {
                body["client_secret"] = serde_json::Value::String(secret.expose().to_owned());
            }
            let mut resp = Response::from_json(&body)?;
            let _ = resp.headers_mut().set("cache-control", "no-store");
            Ok(resp.with_status(201))
        }
        Err(e) => op_error_response(e),
    }
}

// -------------------------------------------------------------------------
// POST /admin/console/clients/:id
// -------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
struct UpdateClientBody {
    name:              Option<String>,
    redirect_uris:     Option<Vec<String>>,
    allowed_scopes:    Option<Vec<String>>,
    /// **RFC 141 C1-141 item 3.** Omit to leave it unchanged; supply
    /// `"client_secret_basic"` or `"client_secret_post"` to switch a
    /// confidential client's transport. `client_type` has no field here —
    /// it cannot be changed by this route (see `ClientRepository::update`'s
    /// doc).
    token_auth_method: Option<String>,
    audience:          Option<String>,
}

pub async fn update<D>(mut req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match auth::resolve_system_admin(&req, &ctx.env).await? {
        Ok(p)  => p,
        Err(r) => return Ok(r),
    };
    if let Err(r) = auth::ensure_role_allows(&principal, AdminAction::ManageClients) {
        return Ok(r);
    }
    let csrf_header = req.headers().get(csrf::CSRF_HEADER_NAME).ok().flatten();
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    if !csrf::verify_csrf_header(csrf_header.as_deref(), &cookie_header) {
        return Response::error("missing or invalid CSRF token", 400);
    }
    let Some(id) = ctx.param("id").cloned() else {
        return Response::error("missing client id", 400);
    };

    let body: UpdateClientBody = match req.json().await {
        Ok(b)  => b,
        Err(_) => return Response::error("invalid JSON body", 400),
    };

    let repo = CloudflareClientRepository::new(&ctx.env);

    // RFC 141 §10.2 — read the previous row first, so the audit event this
    // route gives `OidcClientAudienceChanged` its first writer for can
    // record before/after, as its doc specifies. Also the source of the
    // existing `token_auth_method` when the caller omits it (C1-141 item 3).
    let existing = match repo.find(&id).await {
        Ok(Some(c)) => c,
        Ok(None)    => return Response::error("unknown client", 404),
        Err(_)      => return Response::error("storage error", 500),
    };
    let before_audience = existing.audience;
    let after_audience  = body.audience.clone().filter(|s| !s.is_empty());

    let token_auth_method = match body.token_auth_method.as_deref() {
        None    => existing.token_auth_method,
        Some(s) => match parse_token_auth_method(Some(s)) {
            Ok(m)  => m,
            Err(e) => return Response::error(e, 400),
        },
    };

    let update = ClientUpdate {
        name:           body.name.unwrap_or_default(),
        redirect_uris:  body.redirect_uris.unwrap_or_default(),
        allowed_scopes: body.allowed_scopes.unwrap_or_default(),
        token_auth_method,
        audience:       after_audience.clone(),
    };

    match clients::update_client(&repo, &id, update).await {
        Ok(client) => {
            audit::write_owned(
                &ctx.env, EventKind::AdminClientUpdated,
                Some(principal.id.clone()), Some(client.id.clone()), None,
            ).await.ok();
            if before_audience != after_audience {
                audit::write_owned(
                    &ctx.env, EventKind::OidcClientAudienceChanged,
                    Some(principal.id.clone()), Some(client.id.clone()),
                    Some(format!(
                        "before={},after={}",
                        before_audience.as_deref().unwrap_or("null"),
                        after_audience.as_deref().unwrap_or("null"),
                    )),
                ).await.ok();
            }
            let mut resp = Response::from_json(&serde_json::json!({ "client": client }))?;
            let _ = resp.headers_mut().set("cache-control", "no-store");
            Ok(resp)
        }
        Err(e) => op_error_response(e),
    }
}

// -------------------------------------------------------------------------
// POST /admin/console/clients/:id/rotate-secret
// -------------------------------------------------------------------------

pub async fn rotate_secret<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match auth::resolve_system_admin(&req, &ctx.env).await? {
        Ok(p)  => p,
        Err(r) => return Ok(r),
    };
    if let Err(r) = auth::ensure_role_allows(&principal, AdminAction::ManageClients) {
        return Ok(r);
    }
    let csrf_header = req.headers().get(csrf::CSRF_HEADER_NAME).ok().flatten();
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    if !csrf::verify_csrf_header(csrf_header.as_deref(), &cookie_header) {
        return Response::error("missing or invalid CSRF token", 400);
    }
    let Some(id) = ctx.param("id").cloned() else {
        return Response::error("missing client id", 400);
    };

    let repo = CloudflareClientRepository::new(&ctx.env);
    match clients::rotate_secret(&repo, &id).await {
        Ok(secret) => {
            // RFC 141 §6.1: the event records THAT a secret was minted,
            // never the secret.
            audit::write_owned(
                &ctx.env, EventKind::AdminClientSecretRotated,
                Some(principal.id.clone()), Some(id.clone()), None,
            ).await.ok();
            let mut resp = Response::from_json(&serde_json::json!({
                "client_secret": secret.expose(),
            }))?;
            let _ = resp.headers_mut().set("cache-control", "no-store");
            Ok(resp)
        }
        Err(e) => op_error_response(e),
    }
}

// -------------------------------------------------------------------------
// POST /admin/console/clients/:id/delete
// -------------------------------------------------------------------------

pub async fn delete<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let principal = match auth::resolve_system_admin(&req, &ctx.env).await? {
        Ok(p)  => p,
        Err(r) => return Ok(r),
    };
    if let Err(r) = auth::ensure_role_allows(&principal, AdminAction::ManageClients) {
        return Ok(r);
    }
    let csrf_header = req.headers().get(csrf::CSRF_HEADER_NAME).ok().flatten();
    let cookie_header = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    if !csrf::verify_csrf_header(csrf_header.as_deref(), &cookie_header) {
        return Response::error("missing or invalid CSRF token", 400);
    }
    let Some(id) = ctx.param("id").cloned() else {
        return Response::error("missing client id", 400);
    };

    let repo = CloudflareClientRepository::new(&ctx.env);
    match clients::delete_client(&repo, &id).await {
        Ok(()) => {
            audit::write_owned(
                &ctx.env, EventKind::AdminClientDeleted,
                Some(principal.id.clone()), Some(id.clone()), None,
            ).await.ok();
            Response::from_json(&serde_json::json!({ "ok": true })).map(|mut r| {
                let _ = r.headers_mut().set("cache-control", "no-store");
                r
            })
        }
        Err(e) => op_error_response(e),
    }
}
