//! # cesauth-backend
//!
//! The deployment-facing crate: HTTP routing, authentication flows,
//! OIDC flows, admin console, and post-auth orchestration.
//!
//! The crate is deployment-neutral at the module level.  The
//! Cloudflare Workers entrypoint lives in
//! `entrypoints::cloudflare`; a future self-hosted entrypoint
//! would be `entrypoints::axum`.
//!
//! ## DO re-export dance
//!
//! `#[durable_object]` generates WASM exports under whatever crate is
//! being built as the `cdylib`. Because our DO implementations live in
//! `cesauth-adapter-cloudflare` (a `rlib`), we re-export them via
//! `entrypoints::cloudflare` so the exports land in *this* crate's
//! WASM module. `wrangler.toml`'s DO bindings point at these
//! re-exported names.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations, rust_2018_idioms)]
// RFC 157: crate-scoped, not a `cargo clippy -- -D` flag — the workspace's
// clippy.yml lints every host crate in one shared `cargo clippy` invocation,
// and a command-line `-D` there denies these lints in every crate rustc
// touches while building this one, including `cesauth-core` as a dependency
// (confirmed: it turns a pre-existing, untriaged `cesauth-core` warning into
// a hard compile error). A crate attribute has no such reach — it only
// raises the lint level for this crate's own source, which is what RFC 157
// actually asks for ("the backend crate").
#![deny(unused_imports, unused_variables)]

pub mod adapter;
pub mod audit;
pub mod client_auth;
pub mod config;
pub mod cron_status;
pub mod csrf;
pub mod entrypoints;
pub mod error;
pub mod flash;
pub mod i18n;
pub mod log;
pub mod post_auth;
pub mod request_id;
pub mod routes;
pub mod sweep;
pub mod audit_chain_cron;
pub mod audit_retention_cron;
pub mod session_index_audit;
pub mod session_index_repair_cron;
pub mod turnstile;

#[allow(clippy::wildcard_imports)]
use worker::*;

// DO re-exports are in entrypoints::cloudflare; re-export here so they
// land at the cdylib root where the #[durable_object] WASM exports
// are expected.  Do NOT remove without updating wrangler.toml and
// verifying DO classes still load.
pub use entrypoints::cloudflare::{ActiveSession, AuthChallenge, RateLimit, RefreshTokenFamily};

/// Cloudflare Workers Cron Trigger entry point.
///
/// Configured in `wrangler.toml` `[triggers]` with the schedule
/// `0 4 * * *` (04:00 UTC daily). That one trigger runs six jobs in order:
/// the anonymous-trial and TOTP-enrolment sweep, audit-chain verification,
/// the session-index audit, audit retention, session-index repair and the
/// deletion sweep. A failure of one does not stop the others.
///
/// Errors are logged but never propagated. The scheduled handler returning
/// an error to the runtime is effectively visible only in Cloudflare's
/// invocation history; each job's pass is recorded through `cron_status`,
/// which together with the logs and the audit trail gives operators a more
/// useful surface for "did it run, what did it do".
#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let cron = event.cron();
    match cron.as_str() {
        // Daily 04:00 UTC: anonymous-trial retention sweep
        // (ADR-004 §Q3) + audit chain verification (ADR-010
        // §Phase 2). Run both regardless of which one errors;
        // they're independent tasks and a sweep failure must
        // not block the verification cron, and vice versa.
        "0 4 * * *" => {
            let t0 = worker::Date::now().as_millis() / 1000;
            let sweep_result = sweep::run(&env).await;
            let t1 = worker::Date::now().as_millis() / 1000;
            let _ = cron_status::record_cron_pass(&env, &cron_status::CronPassRecord::new(
                "sweep", t0 as i64, t1 as i64,
                sweep_result.is_ok(),
                sweep_result.as_ref().map(|n| *n as u64).unwrap_or(0),
                "apply",
                sweep_result.err().map(|e| format!("{e:?}")),
            )).await;

            let chain_result = audit_chain_cron::run(&env).await;
            let t2 = worker::Date::now().as_millis() / 1000;
            let _ = cron_status::record_cron_pass(&env, &cron_status::CronPassRecord::new(
                "audit_chain", t1 as i64, t2 as i64,
                chain_result.is_ok(), 0, "apply",
                chain_result.as_ref().err().map(|e| format!("{e:?}")),
            )).await;
            if let Err(e) = &chain_result {
                console_error!("audit chain verification failed: {e:?}");
            }

            let sia_result = session_index_audit::run(&env).await;
            let t3 = worker::Date::now().as_millis() / 1000;
            let processed_sia = sia_result.as_ref().map(|s| s.walked).unwrap_or(0);
            let _ = cron_status::record_cron_pass(&env, &cron_status::CronPassRecord::new(
                "session_index_audit", t2 as i64, t3 as i64,
                sia_result.is_ok(), processed_sia, "apply",
                sia_result.as_ref().err().map(|e| format!("{e:?}")),
            )).await;
            if let Err(e) = &sia_result {
                console_error!("session index audit failed: {e:?}");
            }

            let retention_result = audit_retention_cron::run(&env).await;
            let t4 = worker::Date::now().as_millis() / 1000;
            let _ = cron_status::record_cron_pass(&env, &cron_status::CronPassRecord::new(
                "audit_retention", t3 as i64, t4 as i64,
                retention_result.is_ok(), 0, "apply",
                retention_result.as_ref().err().map(|e| format!("{e:?}")),
            )).await;
            if let Err(e) = &retention_result {
                console_error!("audit retention cron failed: {e:?}");
            }

            let repair_mode = std::env::var("SESSION_INDEX_AUTO_REPAIR")
                .map(|v| if v == "true" { "apply" } else { "dryrun" })
                .unwrap_or("dryrun");
            let repair_result = session_index_repair_cron::run(&env).await;
            let t5 = worker::Date::now().as_millis() / 1000;
            let _ = cron_status::record_cron_pass(&env, &cron_status::CronPassRecord::new(
                "session_index_repair", t4 as i64, t5 as i64,
                repair_result.is_ok(), 0, repair_mode,
                repair_result.as_ref().err().map(|e| format!("{e:?}")),
            )).await;
            if let Err(e) = &repair_result {
                console_error!("session index repair cron failed: {e:?}");
            }

            // RFC 147 cycle 2 (D12): execute deletion requests whose grace
            // period has passed. Independent of every task above — same
            // rule as the rest of this handler, a failure here must not
            // block, and must not be blocked by, any other scheduled task.
            // Before this call, nothing in cesauth ever invoked this
            // function (RFC 147 §13): `sweep::run` only swept anonymous
            // trials and unconfirmed TOTP enrollments.
            let deletion_sweep_result = sweep::sweep_pending_deletions(&env).await;
            let t6 = worker::Date::now().as_millis() / 1000;
            let _ = cron_status::record_cron_pass(&env, &cron_status::CronPassRecord::new(
                "deletion_sweep", t5 as i64, t6 as i64,
                deletion_sweep_result.is_ok(),
                deletion_sweep_result.as_ref().map(|n| *n as u64).unwrap_or(0),
                "apply",
                deletion_sweep_result.as_ref().err().map(|e| format!("{e:?}")),
            )).await;
            if let Err(e) = &deletion_sweep_result {
                console_error!("deletion sweep failed: {e:?}");
            }
        }
        // Unknown schedule. Either a misconfigured `wrangler.toml`
        // or a future trigger that hasn't been wired here yet.
        // Emit a warn-level log and continue — the runtime
        // doesn't expect us to fail.
        other => {
            console_warn!("unknown cron schedule: {other}");
        }
    }
}

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    // Keep the top-level handler tiny: plug into Router, let each route
    // module own its logic. Errors bubble up to `error::into_response`
    // so the shape of what we emit is never ad-hoc.
    let router = Router::new();

    let response = router
        // --- Discovery / JWKS (spec §4.2) -----------------------------
        .get_async("/.well-known/openid-configuration", |req, ctx| async move {
            routes::oidc::discovery(req, ctx).await
        })
        .get_async("/jwks.json", |req, ctx| async move {
            routes::oidc::jwks(req, ctx).await
        })
        // --- OIDC endpoints ------------------------------------------
        .get_async("/authorize",  |req, ctx| async move { routes::oidc::authorize(req, ctx).await })
        .post_async("/token",     |req, ctx| async move { routes::oidc::token(req, ctx).await })
        .post_async("/revoke",    |req, ctx| async move { routes::oidc::revoke(req, ctx).await })
        .post_async("/introspect", |req, ctx| async move { routes::oidc::introspect(req, ctx).await })
        // RFC 040: OIDC /userinfo endpoint (GET + POST per §5.3.1)
        .get_async ("/userinfo",  |req, ctx| async move { routes::oidc::userinfo_handler(req, ctx).await })
        .post_async("/userinfo",  |req, ctx| async move { routes::oidc::userinfo_handler(req, ctx).await })
        // --- WebAuthn -------------------------------------------------
        .post_async("/webauthn/register/start",      |req, ctx| async move {
            routes::webauthn::register_start(req, ctx).await
        })
        .post_async("/webauthn/register/finish",     |req, ctx| async move {
            routes::webauthn::register_finish(req, ctx).await
        })
        .post_async("/webauthn/authenticate/start",  |req, ctx| async move {
            routes::webauthn::authenticate_start(req, ctx).await
        })
        .post_async("/webauthn/authenticate/finish", |req, ctx| async move {
            routes::webauthn::authenticate_finish(req, ctx).await
        })
        // --- Magic Link ----------------------------------------------
        .post_async("/magic-link/request", |req, ctx| async move {
            routes::magic_link::request(req, ctx).await
        })
        .post_async("/magic-link/verify",  |req, ctx| async move {
            routes::magic_link::verify(req, ctx).await
        })
        // --- /me/* user self-service (v0.29.0+) -----------------------
        // Security Center index — added in v0.31.0 (P0-A). Read-only
        // summary of the user's auth state with links to dedicated
        // forms for enroll / disable.
        .get_async ("/me/security",                     |req, ctx| async move {
            routes::me::security::get_handler(req, ctx.env).await
        })
        .get_async ("/me/security.json",                |req, ctx| async move {
            routes::me::security::get_json_handler(req, ctx.env).await
        })
        .get_async ("/me/security/sessions",            |req, ctx| async move {
            routes::me::sessions::get_handler(req, ctx).await
        })
        .get_async ("/me/security/sessions.json",       |req, ctx| async move {
            routes::me::sessions::get_json_handler(req, ctx).await
        })
        .post_async("/me/security/sessions/revoke-others", |req, ctx| async move {
            // v0.45.0 — bulk revoke (ADR-012 §Q4).
            routes::me::sessions::post_revoke_others(req, ctx).await
        })
        .post_async("/me/security/sessions/:session_id/revoke", |req, ctx| async move {
            routes::me::sessions::post_revoke(req, ctx).await
        })
        // RFC 044: Self-service deletion request (JSON contract, RFC 149 §2)
        .post_async("/me/security/delete-account", |req, ctx| async move {
            routes::deletions::request_self(req, ctx).await
        })
        // RFC 149: form-encoded human path + self-service cancel
        .post_async("/me/security/delete-account/request", |req, ctx| async move {
            routes::deletions::request_self_form(req, ctx).await
        })
        .post_async("/me/security/delete-account/cancel", |req, ctx| async move {
            routes::deletions::cancel_self(req, ctx).await
        })
        .get_async ("/me/security/totp/enroll",         |req, ctx| async move {
            routes::me::totp::enroll::get_handler(req, ctx.env).await
        })
        .get_async ("/me/security/totp/enroll.json",    |req, ctx| async move {
            routes::me::totp::enroll::get_json_handler(req, ctx.env).await
        })
        .post_async("/me/security/totp/enroll/confirm", |req, ctx| async move {
            routes::me::totp::enroll::post_confirm_handler(req, ctx.env).await
        })
        .get_async ("/me/security/totp/verify",         |req, ctx| async move {
            routes::me::totp::verify::get_handler(req, ctx.env).await
        })
        .post_async("/me/security/totp/verify",         |req, ctx| async move {
            routes::me::totp::verify::post_handler(req, ctx.env).await
        })
        .post_async("/me/security/totp/recover",        |req, ctx| async move {
            routes::me::totp::recover::post_handler(req, ctx.env).await
        })
        .get_async ("/me/security/totp/disable",        |req, ctx| async move {
            routes::me::totp::disable::get_handler(req, ctx.env).await
        })
        .get_async ("/me/security/totp/disable.json",   |req, ctx| async move {
            routes::me::totp::disable::get_json_handler(req, ctx.env).await
        })
        .post_async("/me/security/totp/disable",        |req, ctx| async move {
            routes::me::totp::disable::post_handler(req, ctx.env).await
        })
        // --- Admin API ------------------------------------------------
        .post_async("/admin/users",          |req, ctx| async move { routes::admin::create_user(req, ctx).await })
        .delete_async("/admin/sessions/:id", |req, ctx| async move { routes::admin::revoke_session(req, ctx).await })
        // --- Admin Console (v0.3.0) ----------------------------------
        .get_async ("/admin/login",                          |req, ctx| async move { routes::admin::admin_login::get_handler(req, ctx).await })
        .post_async("/admin/login",                          |req, ctx| async move { routes::admin::admin_login::post_handler(req, ctx).await })
        .get_async ("/admin/console",                          |req, ctx| async move { routes::admin::console::overview::page(req, ctx).await })
        .get_async ("/admin/console.json",                      |req, ctx| async move { routes::admin::console::overview::page_json(req, ctx).await })
        .get_async ("/admin/console/cost",                     |req, ctx| async move { routes::admin::console::cost::page(req, ctx).await })
        .get_async ("/admin/console/safety",                   |req, ctx| async move { routes::admin::console::safety::page(req, ctx).await })
        .post_async("/admin/console/safety/:bucket/verify",    |req, ctx| async move { routes::admin::console::safety::verify(req, ctx).await })
        .get_async ("/admin/console/audit",                    |req, ctx| async move { routes::admin::console::audit::page(req, ctx).await })
        .get_async ("/admin/console/audit.json",               |req, ctx| async move { routes::admin::console::audit::page_json(req, ctx).await })
        .post_async("/admin/console/audit/export",             |req, ctx| async move { routes::admin::console::audit_export::export(req, ctx).await })
        .get_async ("/admin/console/audit/chain",              |req, ctx| async move { routes::admin::console::audit_chain::page(req, ctx).await })
        .get_async ("/admin/console/audit/chain.json",         |req, ctx| async move { routes::admin::console::audit_chain::page_json(req, ctx).await })
        .post_async("/admin/console/audit/chain/verify",       |req, ctx| async move { routes::admin::console::audit_chain::verify_now(req, ctx).await })
        .post_async("/admin/console/audit/chain/acknowledge",  |req, ctx| async move { routes::admin::console::audit_chain::acknowledge(req, ctx).await })
        .get_async ("/admin/console/config",                   |req, ctx| async move { routes::admin::console::config::page(req, ctx).await })
        .post_async("/admin/console/config/:bucket/preview",   |req, ctx| async move { routes::admin::console::config::preview(req, ctx).await })
        .post_async("/admin/console/config/:bucket/apply",     |req, ctx| async move { routes::admin::console::config::apply(req, ctx).await })
        .get_async ("/admin/console/alerts",                   |req, ctx| async move { routes::admin::console::alerts::page(req, ctx).await })
        .post_async("/admin/console/thresholds/:name",         |req, ctx| async move { routes::admin::console::actions::threshold(req, ctx).await })
        // --- Admin Console (v0.4.0) ----------------------------------
        // HTML two-step confirmation for bucket-safety edits.
        .get_async ("/admin/console/config/:bucket/edit",      |req, ctx| async move { routes::admin::console::config::edit_form(req, ctx).await })
        .post_async("/admin/console/config/:bucket/edit",      |req, ctx| async move { routes::admin::console::config::edit_submit(req, ctx).await })
        // Admin-token CRUD (Super-only).
        .get_async ("/admin/console/tokens",                   |req, ctx| async move { routes::admin::console::tokens::list(req, ctx).await })
        .get_async ("/admin/console/tokens.json",               |req, ctx| async move { routes::admin::console::tokens::list_json(req, ctx).await })
        .get_async ("/admin/console/tokens/new",               |req, ctx| async move { routes::admin::console::tokens::new_form(req, ctx).await })
        .post_async("/admin/console/tokens",                   |req, ctx| async move { routes::admin::console::tokens::create(req, ctx).await })
        // RFC 081: cron pass status surface
        .get_async ("/admin/console/operations",               |req, ctx| async move { routes::admin::console::operations_route::page(req, ctx).await })
        .get_async ("/admin/console/operations.json",           |req, ctx| async move { routes::admin::console::operations_route::page_json(req, ctx).await })
        .post_async("/admin/console/tokens/:id/disable",       |req, ctx| async move { routes::admin::console::tokens::disable(req, ctx).await })
        // --- OIDC client registration (RFC 141) -----------------------
        .get_async ("/admin/console/clients",                      |req, ctx| async move { routes::admin::console::clients::list(req, ctx).await })
        .get_async ("/admin/console/clients.json",                  |req, ctx| async move { routes::admin::console::clients::list_json(req, ctx).await })
        .post_async("/admin/console/clients",                      |req, ctx| async move { routes::admin::console::clients::create(req, ctx).await })
        .post_async("/admin/console/clients/:id",                  |req, ctx| async move { routes::admin::console::clients::update(req, ctx).await })
        .post_async("/admin/console/clients/:id/rotate-secret",    |req, ctx| async move { routes::admin::console::clients::rotate_secret(req, ctx).await })
        .post_async("/admin/console/clients/:id/delete",           |req, ctx| async move { routes::admin::console::clients::delete(req, ctx).await })
        // --- tenancy console (v0.8.0 read pages) ------------------------
        // Operator-facing inspection of the v0.4.x tenancy-service
        // state. Every read route is open to ViewTenancy (every
        // valid role); see `routes/admin/tenancy_console.rs`.
        .get_async("/admin/tenancy",                                            |req, ctx| async move { routes::admin::tenancy_console::overview::page(req, ctx).await })
        .get_async("/admin/tenancy.json",                                            |req, ctx| async move { routes::admin::tenancy_console::overview::page_json(req, ctx).await })
        .get_async("/admin/tenancy/tenants",                                    |req, ctx| async move { routes::admin::tenancy_console::tenants::page(req, ctx).await })
        .get_async("/admin/tenancy/tenants.json",                                    |req, ctx| async move { routes::admin::tenancy_console::tenants::page_json(req, ctx).await })
        .get_async("/admin/tenancy/tenants/:tid",                               |req, ctx| async move { routes::admin::tenancy_console::tenant_detail::page(req, ctx).await })
        .get_async("/admin/tenancy/tenants/:tid/detail.json",                        |req, ctx| async move { routes::admin::tenancy_console::tenant_detail::page_json(req, ctx).await })
        // RFC 068: Tenant suspend/restore (§16.8)
        .post_async("/admin/tenancy/tenants/:id/suspend",                       |req, ctx| async move { routes::admin::tenancy_console::tenant_detail::suspend(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:id/restore",                       |req, ctx| async move { routes::admin::tenancy_console::tenant_detail::restore(req, ctx).await })
        .get_async("/admin/tenancy/tenants/:tid/subscription/history",          |req, ctx| async move { routes::admin::tenancy_console::subscription::page(req, ctx).await })
        .get_async("/admin/tenancy/organizations/:oid",                         |req, ctx| async move { routes::admin::tenancy_console::organizations::page(req, ctx).await })
        .get_async("/admin/tenancy/users/:uid/role_assignments",                |req, ctx| async move { routes::admin::tenancy_console::role_assignments::page(req, ctx).await })
        // --- tenancy console mutations (v0.9.0) -------------------------
        // HTML forms wrapping the v0.7.0 JSON API. All gated through
        // `AdminAction::ManageTenancy` (Operations+); see
        // `routes/admin/tenancy/forms.rs`. Destructive mutations
        // (status changes, group delete, plan/status changes) go
        // through the v0.4.0-style preview/confirm flow.
        .get_async ("/admin/tenancy/tenants/new",                                |req, ctx| async move { routes::admin::tenancy_console::forms::tenant_create::form(req, ctx).await })
        .post_async("/admin/tenancy/tenants/new",                                |req, ctx| async move { routes::admin::tenancy_console::forms::tenant_create::submit(req, ctx).await })
        .get_async ("/admin/tenancy/tenants/:tid/status",                        |req, ctx| async move { routes::admin::tenancy_console::forms::tenant_set_status::form(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/status",                        |req, ctx| async move { routes::admin::tenancy_console::forms::tenant_set_status::submit(req, ctx).await })
        .get_async ("/admin/tenancy/tenants/:tid/organizations/new",             |req, ctx| async move { routes::admin::tenancy_console::forms::organization_create::form(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/organizations/new",             |req, ctx| async move { routes::admin::tenancy_console::forms::organization_create::submit(req, ctx).await })
        .get_async ("/admin/tenancy/organizations/:oid/status",                  |req, ctx| async move { routes::admin::tenancy_console::forms::organization_set_status::form(req, ctx).await })
        .post_async("/admin/tenancy/organizations/:oid/status",                  |req, ctx| async move { routes::admin::tenancy_console::forms::organization_set_status::submit(req, ctx).await })
        .get_async ("/admin/tenancy/tenants/:tid/groups/new",                    |req, ctx| async move { routes::admin::tenancy_console::forms::group_create::form_tenant(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/groups/new",                    |req, ctx| async move { routes::admin::tenancy_console::forms::group_create::submit_tenant(req, ctx).await })
        .get_async ("/admin/tenancy/organizations/:oid/groups/new",              |req, ctx| async move { routes::admin::tenancy_console::forms::group_create::form_org(req, ctx).await })
        .post_async("/admin/tenancy/organizations/:oid/groups/new",              |req, ctx| async move { routes::admin::tenancy_console::forms::group_create::submit_org(req, ctx).await })
        .get_async ("/admin/tenancy/groups/:gid/delete",                         |req, ctx| async move { routes::admin::tenancy_console::forms::group_delete::confirm(req, ctx).await })
        .post_async("/admin/tenancy/groups/:gid/delete",                         |req, ctx| async move { routes::admin::tenancy_console::forms::group_delete::submit(req, ctx).await })
        .get_async ("/admin/tenancy/tenants/:tid/subscription/plan",             |req, ctx| async move { routes::admin::tenancy_console::forms::subscription_set_plan::form(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/subscription/plan",             |req, ctx| async move { routes::admin::tenancy_console::forms::subscription_set_plan::submit(req, ctx).await })
        .get_async ("/admin/tenancy/tenants/:tid/subscription/status",           |req, ctx| async move { routes::admin::tenancy_console::forms::subscription_set_status::form(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/subscription/status",           |req, ctx| async move { routes::admin::tenancy_console::forms::subscription_set_status::submit(req, ctx).await })
        // --- tenancy console mutations (v0.10.0: memberships + role assignments) ---
        // Three flavors of membership add/remove (one-click submit
        // for add, single-step confirm for remove) plus role
        // assignment grant/revoke. Gated through `ManageTenancy`.
        .get_async ("/admin/tenancy/tenants/:tid/memberships/new",                       |req, ctx| async move { routes::admin::tenancy_console::forms::membership_add::form_tenant(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/memberships/new",                       |req, ctx| async move { routes::admin::tenancy_console::forms::membership_add::submit_tenant(req, ctx).await })
        .get_async ("/admin/tenancy/tenants/:tid/memberships/:uid/delete",               |req, ctx| async move { routes::admin::tenancy_console::forms::membership_remove::confirm_tenant(req, ctx).await })
        .post_async("/admin/tenancy/tenants/:tid/memberships/:uid/delete",               |req, ctx| async move { routes::admin::tenancy_console::forms::membership_remove::submit_tenant(req, ctx).await })
        .get_async ("/admin/tenancy/organizations/:oid/memberships/new",                 |req, ctx| async move { routes::admin::tenancy_console::forms::membership_add::form_org(req, ctx).await })
        .post_async("/admin/tenancy/organizations/:oid/memberships/new",                 |req, ctx| async move { routes::admin::tenancy_console::forms::membership_add::submit_org(req, ctx).await })
        .get_async ("/admin/tenancy/organizations/:oid/memberships/:uid/delete",         |req, ctx| async move { routes::admin::tenancy_console::forms::membership_remove::confirm_org(req, ctx).await })
        .post_async("/admin/tenancy/organizations/:oid/memberships/:uid/delete",         |req, ctx| async move { routes::admin::tenancy_console::forms::membership_remove::submit_org(req, ctx).await })
        .get_async ("/admin/tenancy/groups/:gid/memberships/new",                        |req, ctx| async move { routes::admin::tenancy_console::forms::membership_add::form_group(req, ctx).await })
        .post_async("/admin/tenancy/groups/:gid/memberships/new",                        |req, ctx| async move { routes::admin::tenancy_console::forms::membership_add::submit_group(req, ctx).await })
        .get_async ("/admin/tenancy/groups/:gid/memberships/:uid/delete",                |req, ctx| async move { routes::admin::tenancy_console::forms::membership_remove::confirm_group(req, ctx).await })
        .post_async("/admin/tenancy/groups/:gid/memberships/:uid/delete",                |req, ctx| async move { routes::admin::tenancy_console::forms::membership_remove::submit_group(req, ctx).await })
        .get_async ("/admin/tenancy/users/:uid/role_assignments/new",                    |req, ctx| async move { routes::admin::tenancy_console::forms::role_assignment_create::form(req, ctx).await })
        .post_async("/admin/tenancy/users/:uid/role_assignments/new",                    |req, ctx| async move { routes::admin::tenancy_console::forms::role_assignment_create::submit(req, ctx).await })
        .get_async ("/admin/tenancy/role_assignments/:id/delete",                        |req, ctx| async move { routes::admin::tenancy_console::forms::role_assignment_delete::confirm(req, ctx).await })
        .post_async("/admin/tenancy/role_assignments/:id/delete",                        |req, ctx| async move { routes::admin::tenancy_console::forms::role_assignment_delete::submit(req, ctx).await })
        // --- tenant-scoped admin surface (v0.13.0) ---------------------
        // Reachable from a tenant-side login, gated through the
        // user-as-bearer admin token (per ADR-002). Per-route auth
        // gate enforces:
        //   1. principal.user_id.is_some() — system-admin tokens are
        //      refused at this surface (ADR-003 separation)
        //   2. URL :slug resolves to a real tenant
        //   3. principal's user belongs to that tenant — the
        //      structural defense against tenant-boundary leakage
        // See `routes/admin/tenant_admin/gate.rs`. v0.13.0 ships read
        // pages only; mutation forms land in 0.14.0.
        .get_async("/admin/t/:slug",                                                     |req, ctx| async move { routes::admin::tenant_admin::overview::page(req, ctx).await })
        .get_async("/admin/t/:slug/detail.json",                                              |req, ctx| async move { routes::admin::tenant_admin::overview::page_json(req, ctx).await })
        .get_async("/admin/t/:slug/organizations",                                       |req, ctx| async move { routes::admin::tenant_admin::organizations::page(req, ctx).await })
        .get_async("/admin/t/:slug/organizations.json",                                       |req, ctx| async move { routes::admin::tenant_admin::organizations::page_json(req, ctx).await })
        .get_async("/admin/t/:slug/organizations/:oid",                                  |req, ctx| async move { routes::admin::tenant_admin::organization_detail::page(req, ctx).await })
        .get_async("/admin/t/:slug/users",                                               |req, ctx| async move { routes::admin::tenant_admin::users::page(req, ctx).await })
        .get_async("/admin/t/:slug/users.json",                                                |req, ctx| async move { routes::admin::tenant_admin::users::page_json(req, ctx).await })
        .get_async("/admin/t/:slug/users/:uid/role_assignments",                         |req, ctx| async move { routes::admin::tenant_admin::role_assignments::page(req, ctx).await })
        .get_async("/admin/t/:slug/subscription",                                        |req, ctx| async move { routes::admin::tenant_admin::subscription::page(req, ctx).await })
        .get_async("/admin/t/:slug/subscription.json",                                        |req, ctx| async move { routes::admin::tenant_admin::subscription::page_json(req, ctx).await })
        // --- tenant-scoped mutation forms (v0.14.0) -----------------
        // Each form has GET (form) + POST (preview/apply via the
        // `confirm` form field). Per-route auth: gate's 3-step
        // opening + check_action with the relevant write permission.
        // Audit emissions use `via=tenant-admin,tenant=<id>` to
        // distinguish them from system-admin originated entries.
        .get_async ("/admin/t/:slug/organizations/new",                                      |req, ctx| async move { routes::admin::tenant_admin::forms::organization_create::form(req, ctx).await })
        .get_async ("/admin/t/:slug/organizations/new.json",                                    |req, ctx| async move { routes::admin::tenant_admin::forms::organization_create::form_json(req, ctx).await })
        .post_async("/admin/t/:slug/organizations/new",                                      |req, ctx| async move { routes::admin::tenant_admin::forms::organization_create::submit(req, ctx).await })
        .get_async ("/admin/t/:slug/organizations/:oid/status",                              |req, ctx| async move { routes::admin::tenant_admin::forms::organization_set_status::form(req, ctx).await })
        .post_async("/admin/t/:slug/organizations/:oid/status",                              |req, ctx| async move { routes::admin::tenant_admin::forms::organization_set_status::submit(req, ctx).await })
        .get_async ("/admin/t/:slug/organizations/:oid/groups/new",                          |req, ctx| async move { routes::admin::tenant_admin::forms::group_create::form(req, ctx).await })
        .get_async ("/admin/t/:slug/organizations/:oid/groups/new.json",                         |req, ctx| async move { routes::admin::tenant_admin::forms::group_create::form_json(req, ctx).await })
        .post_async("/admin/t/:slug/organizations/:oid/groups/new",                          |req, ctx| async move { routes::admin::tenant_admin::forms::group_create::submit(req, ctx).await })
        .get_async ("/admin/t/:slug/groups/:gid/delete",                                     |req, ctx| async move { routes::admin::tenant_admin::forms::group_delete::form(req, ctx).await })
        .post_async("/admin/t/:slug/groups/:gid/delete",                                     |req, ctx| async move { routes::admin::tenant_admin::forms::group_delete::submit(req, ctx).await })
        .get_async ("/admin/t/:slug/users/:uid/role_assignments/new",                        |req, ctx| async move { routes::admin::tenant_admin::forms::role_assignment_grant::form(req, ctx).await })
        .post_async("/admin/t/:slug/users/:uid/role_assignments/new",                        |req, ctx| async move { routes::admin::tenant_admin::forms::role_assignment_grant::submit(req, ctx).await })
        .get_async ("/admin/t/:slug/role_assignments/:id/delete",                            |req, ctx| async move { routes::admin::tenant_admin::forms::role_assignment_revoke::form(req, ctx).await })
        .post_async("/admin/t/:slug/role_assignments/:id/delete",                            |req, ctx| async move { routes::admin::tenant_admin::forms::role_assignment_revoke::submit(req, ctx).await })
        // --- tenant-scoped membership forms (v0.15.0) ---------------
        // Three flavors (tenant / organization / group). Add forms
        // are one-click additive submits; Remove forms use
        // confirm-page → POST-with-`confirm=yes` to apply. All run
        // through the v0.13.0 gate composition with the relevant
        // *_MEMBER_ADD / *_MEMBER_REMOVE permission. Defense-in-
        // depth: target user_id is verified to belong to this
        // tenant before any add proceeds.
        .get_async ("/admin/t/:slug/memberships/new",                                        |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::form_tenant(req, ctx).await })
        .get_async ("/admin/t/:slug/memberships/new.json",                                      |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::form_tenant_json(req, ctx).await })
        .post_async("/admin/t/:slug/memberships",                                            |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::submit_tenant(req, ctx).await })
        .get_async ("/admin/t/:slug/memberships/:uid/delete",                                |req, ctx| async move { routes::admin::tenant_admin::forms::membership_remove::confirm_tenant(req, ctx).await })
        .post_async("/admin/t/:slug/memberships/:uid/delete",                                |req, ctx| async move { routes::admin::tenant_admin::forms::membership_remove::submit_tenant(req, ctx).await })
        .get_async ("/admin/t/:slug/organizations/:oid/memberships/new",                     |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::form_org(req, ctx).await })
        .post_async("/admin/t/:slug/organizations/:oid/memberships",                         |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::submit_org(req, ctx).await })
        .get_async ("/admin/t/:slug/organizations/:oid/memberships/:uid/delete",             |req, ctx| async move { routes::admin::tenant_admin::forms::membership_remove::confirm_org(req, ctx).await })
        .post_async("/admin/t/:slug/organizations/:oid/memberships/:uid/delete",             |req, ctx| async move { routes::admin::tenant_admin::forms::membership_remove::submit_org(req, ctx).await })
        .get_async ("/admin/t/:slug/groups/:gid/memberships/new",                            |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::form_group(req, ctx).await })
        .post_async("/admin/t/:slug/groups/:gid/memberships",                                |req, ctx| async move { routes::admin::tenant_admin::forms::membership_add::submit_group(req, ctx).await })
        .get_async ("/admin/t/:slug/groups/:gid/memberships/:uid/delete",                    |req, ctx| async move { routes::admin::tenant_admin::forms::membership_remove::confirm_group(req, ctx).await })
        .post_async("/admin/t/:slug/groups/:gid/memberships/:uid/delete",                    |req, ctx| async move { routes::admin::tenant_admin::forms::membership_remove::submit_group(req, ctx).await })
        // RFC 043: Invitation tokens
        .get_async ("/admin/t/:slug/invitations",                  |req, ctx| async move { routes::invitations::list(req, ctx).await })
        .get_async ("/admin/t/:slug/invitations.json",                  |req, ctx| async move { routes::invitations::list_json(req, ctx).await })
        .post_async("/admin/t/:slug/invitations",                  |req, ctx| async move { routes::invitations::issue(req, ctx).await })
        .post_async("/admin/t/:slug/invitations/:id/revoke",       |req, ctx| async move { routes::invitations::revoke(req, ctx).await })
        .get_async ("/accept-invite",                              |req, ctx| async move { routes::invitations::accept_page(req, ctx).await })
        .post_async("/accept-invite",                              |req, ctx| async move { routes::invitations::accept_submit(req, ctx).await })
        // RFC 044: Deletion requests
        .get_async ("/admin/t/:slug/deletion-requests",            |req, ctx| async move { routes::deletions::admin_list(req, ctx).await })
        .post_async("/admin/t/:slug/deletion-requests/:id/cancel", |req, ctx| async move { routes::deletions::admin_cancel(req, ctx).await })
        .post_async("/admin/t/:slug/deletion-requests/:id/execute",|req, ctx| async move { routes::deletions::admin_execute(req, ctx).await })
        // --- system-admin token-mint UI (v0.14.0) -------------------
        // Lives on the system-admin surface so tenant admins cannot
        // self-mint per ADR-002 / ADR-003. Issues user-bound tokens
        // via AdminTokenRepository::create_user_bound. Plaintext is
        // shown ONCE on the apply page; refresh loses it.
        .get_async ("/admin/tenancy/users/:uid/tokens/new",                                  |req, ctx| async move { routes::admin::tenancy_console::forms::token_mint::form(req, ctx).await })
        .post_async("/admin/tenancy/users/:uid/tokens/new",                                  |req, ctx| async move { routes::admin::tenancy_console::forms::token_mint::submit(req, ctx).await })
        // --- tenancy-service API (v0.7.0) ----------------------------
        // JSON-only surface for operator-driven tenant / org / group /
        // role-assignment / subscription provisioning. Gated through
        // the same admin-bearer auth as `/admin/console/*`. See
        // `routes/api_v1.rs` for the full route catalogue and the
        // design rationale (admin-bearer vs user-as-bearer).
        .post_async  ("/api/v1/tenants",                                     |req, ctx| async move { routes::api_v1::tenants::create(req, ctx).await })
        .get_async   ("/api/v1/tenants",                                     |req, ctx| async move { routes::api_v1::tenants::list(req, ctx).await })
        // --- anonymous trial (v0.17.0, ADR-004) ---------------------
        // /begin is unauthenticated; per-IP rate limit only. Mints
        // a short-lived bearer + an `account_type='anonymous'` user
        // row. /promote is gated on the anonymous bearer; two-step
        // (issue OTP / verify OTP) using the same Magic Link
        // infrastructure as fresh self-registration. The promotion
        // UPDATEs the existing user row in place, preserving the
        // user_id (ADR-004 §Q4).
        .post_async  ("/api/v1/anonymous/begin",                             |req, ctx| async move { routes::api_v1::anonymous::begin(req, ctx).await })
        .post_async  ("/api/v1/anonymous/promote",                           |req, ctx| async move { routes::api_v1::anonymous::promote(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid",                                |req, ctx| async move { routes::api_v1::tenants::get(req, ctx).await })
        .patch_async ("/api/v1/tenants/:tid",                                |req, ctx| async move { routes::api_v1::tenants::update(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/status",                         |req, ctx| async move { routes::api_v1::tenants::set_status(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/organizations",                  |req, ctx| async move { routes::api_v1::organizations::create(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid/organizations",                  |req, ctx| async move { routes::api_v1::organizations::list(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid/organizations/:oid",             |req, ctx| async move { routes::api_v1::organizations::get(req, ctx).await })
        .patch_async ("/api/v1/tenants/:tid/organizations/:oid",             |req, ctx| async move { routes::api_v1::organizations::update(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/organizations/:oid/status",      |req, ctx| async move { routes::api_v1::organizations::set_status(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/groups",                         |req, ctx| async move { routes::api_v1::groups::create(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid/groups",                         |req, ctx| async move { routes::api_v1::groups::list(req, ctx).await })
        .delete_async("/api/v1/groups/:gid",                                 |req, ctx| async move { routes::api_v1::groups::delete(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/memberships",                    |req, ctx| async move { routes::api_v1::memberships::add_tenant(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid/memberships",                    |req, ctx| async move { routes::api_v1::memberships::list_tenant(req, ctx).await })
        .delete_async("/api/v1/tenants/:tid/memberships/:uid",               |req, ctx| async move { routes::api_v1::memberships::remove_tenant(req, ctx).await })
        .post_async  ("/api/v1/organizations/:oid/memberships",              |req, ctx| async move { routes::api_v1::memberships::add_org(req, ctx).await })
        .get_async   ("/api/v1/organizations/:oid/memberships",              |req, ctx| async move { routes::api_v1::memberships::list_org(req, ctx).await })
        .delete_async("/api/v1/organizations/:oid/memberships/:uid",         |req, ctx| async move { routes::api_v1::memberships::remove_org(req, ctx).await })
        .post_async  ("/api/v1/groups/:gid/memberships",                     |req, ctx| async move { routes::api_v1::memberships::add_group(req, ctx).await })
        .get_async   ("/api/v1/groups/:gid/memberships",                     |req, ctx| async move { routes::api_v1::memberships::list_group(req, ctx).await })
        .delete_async("/api/v1/groups/:gid/memberships/:uid",                |req, ctx| async move { routes::api_v1::memberships::remove_group(req, ctx).await })
        .post_async  ("/api/v1/role_assignments",                            |req, ctx| async move { routes::api_v1::role_assignments::create(req, ctx).await })
        .delete_async("/api/v1/role_assignments/:id",                        |req, ctx| async move { routes::api_v1::role_assignments::delete(req, ctx).await })
        .get_async   ("/api/v1/users/:uid/role_assignments",                 |req, ctx| async move { routes::api_v1::role_assignments::list_for_user(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid/subscription",                   |req, ctx| async move { routes::api_v1::subscriptions::get(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/subscription/plan",              |req, ctx| async move { routes::api_v1::subscriptions::set_plan(req, ctx).await })
        .post_async  ("/api/v1/tenants/:tid/subscription/status",            |req, ctx| async move { routes::api_v1::subscriptions::set_status(req, ctx).await })
        .get_async   ("/api/v1/tenants/:tid/subscription/history",           |req, ctx| async move { routes::api_v1::subscriptions::list_history(req, ctx).await })
        // --- UI -------------------------------------------------------
        .get_async("/",         |req, ctx| async move { routes::ui::login(req, ctx).await })
        .get_async("/login",    |req, ctx| async move { routes::ui::login(req, ctx).await })
        .get_async("/login.json", |req, ctx| async move { routes::ui::login_json(req, ctx).await })
        // --- Session management ---------------------------------------
        .post_async("/logout",  |req, ctx| async move { routes::session::logout(req, ctx).await })
        // --- Dev-only (guarded by WRANGLER_LOCAL=1) ------------------
        // These exist to make `docs/local-development.md` runnable
        // from curl without the full session-cookie flow. Production
        // deploys MUST NOT set WRANGLER_LOCAL; the handlers return 404
        // when the var is unset.
        .post_async("/__dev/stage-auth-code/:handle", |req, ctx| async move {
            routes::dev::stage_auth_code(req, ctx).await
        })
        .get_async("/__dev/audit", |req, ctx| async move {
            routes::dev::list_audit(req, ctx).await
        })
        // --- Default (404) --------------------------------------------
        .or_else_any_method_async("/*catchall", |_req, _ctx| async move {
            Response::error("not found", 404)
        })
        .run(req, env.clone())
        .await;

    // Apply the security-headers middleware. This catches every
    // response — handler success, handler error, default-404 —
    // and ensures the universal headers are present. Per-route
    // CSPs (login page, OIDC consent) are preserved; the
    // middleware does not clobber existing headers.
    let _ = ctx;
    response.map(|r| security_headers::apply(r, &env))
}

mod security_headers {
    //! Worker-side glue around `cesauth_core::security_headers`.
    //!
    //! Reads operator-supplied env vars
    //! (`SECURITY_HEADERS_CSP` / `STS` / `DISABLE_HTML_ONLY`),
    //! inspects the outgoing response's `Content-Type` and
    //! already-set headers, and writes the additional security
    //! headers via `worker::Headers::set`.
    //!
    //! Pure logic lives in `cesauth_core::security_headers`. This
    //! module is the I/O shim — env reads, header reads, header
    //! writes.
    //!
    //! Per ADR-007 §Q1, this is the single site that applies
    //! security headers. Route handlers MAY set their own
    //! `Content-Security-Policy` (login page, authorize page,
    //! admin console — all do this currently due to inline
    //! styles/scripts in templates) and the middleware will not
    //! clobber. Routes MUST NOT skip the middleware — there's no
    //! way to opt out, by design.

    use cesauth_core::security_headers::{
        CspNonce, headers_for_response, is_html_content_type, SecurityHeadersConfig,
    };
    use worker::{Env, Response};

    /// The names of headers we MAY set, used to read the
    /// already-set names off the response. The list is small
    /// enough to walk linearly.
    const CANDIDATE_HEADER_NAMES: &[&str] = &[
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Strict-Transport-Security",
        "Permissions-Policy",
        "Content-Security-Policy",
        "X-Frame-Options",
    ];

    /// Apply the security-headers middleware to one response.
    /// Reads env, inspects response, writes additional headers.
    ///
    /// **v0.52.0 (RFC 006)**: for HTML responses, generates a
    /// per-request `CspNonce`, sets it on the `cesauth_frontend` renderer
    /// via `cesauth_frontend::set_render_nonce`, and injects it into the
    /// `Content-Security-Policy` header. This drops `'unsafe-inline'`
    /// from the CSP for all HTML responses.
    ///
    /// Note: `apply` is called **after** the route handler already
    /// rendered the HTML body via `set_render_nonce` in the handler.
    /// For nonce / CSP to be consistent the nonce must be generated
    /// before the template render and re-used here for the header.
    /// This function reads the nonce back from `cesauth_frontend::render_nonce()`
    /// rather than generating a new one.
    pub fn apply(mut resp: Response, env: &Env) -> Response {
        // Build the config from env.
        let csp_override = env.var("SECURITY_HEADERS_CSP").ok().map(|v| v.to_string());
        let sts_override = env.var("SECURITY_HEADERS_STS").ok().map(|v| v.to_string());
        let disable_value = env.var("SECURITY_HEADERS_DISABLE_HTML_ONLY")
            .ok().map(|v| v.to_string());

        let config = SecurityHeadersConfig::from_env(
            csp_override.as_deref(),
            sts_override.as_deref(),
            disable_value.as_deref(),
        );

        let content_type = resp.headers().get("Content-Type").ok().flatten();
        let is_html = is_html_content_type(content_type.as_deref());

        // For HTML responses, read the nonce that was set by the route
        // handler before it called the template render. If the nonce is
        // empty (non-HTML path, or a handler that didn't set it), the
        // CSP builder falls back to the config value unchanged.
        let nonce_str = cesauth_frontend::render_nonce();
        let nonce = if !nonce_str.is_empty() {
            Some(CspNonce::from_str(&nonce_str))
        } else {
            None
        };

        let already_set: Vec<&str> = CANDIDATE_HEADER_NAMES
            .iter()
            .filter(|name| {
                resp.headers().get(name).ok().flatten().is_some()
            })
            .copied()
            .collect();

        let to_apply = headers_for_response(&config, is_html, &already_set, nonce.as_ref());

        let h = resp.headers_mut();
        for header in to_apply {
            let _ = h.set(header.name, &header.value);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    /// **RFC 011 (v0.50.3)** — no duplicate `(method, path)` tuples in
    /// the route registration block. The second `/me/security/sessions`
    /// block was merge-conflict residue from v0.35.0 and was removed;
    /// this test prevents it (or any future duplicate) from re-appearing.
    /// `workers-rs` router's "last wins" semantics mean a duplicate is
    /// silent in production until someone modifies one copy and not the
    /// other — a genuine regression trap.
    #[test]
    fn no_duplicate_route_registrations() {
        let src = include_str!("lib.rs");
        // Extract (method, path) pairs from `.METHOD_async("PATH"` patterns.
        let mut seen: std::collections::HashMap<String, Vec<usize>> = Default::default();
        for (idx, line) in src.lines().enumerate() {
            let line = line.trim();
            // Match `.get_async(`, `.post_async(`, `.put_async(`, `.delete_async(`
            for method in &["get_async", "post_async", "put_async", "delete_async"] {
                let needle = format!(".{method}(\"");
                if let Some(pos) = line.find(&needle) {
                    let rest = &line[pos + needle.len()..];
                    if let Some(end) = rest.find('"') {
                        let path = &rest[..end];
                        let key = format!("{method}:{path}");
                        seen.entry(key).or_default().push(idx + 1);
                    }
                }
            }
        }
        let dupes: Vec<String> = seen
            .into_iter()
            .filter(|(_, lines)| lines.len() > 1)
            .map(|(key, lines)| format!("{key} (lines: {lines:?})"))
            .collect();
        assert!(
            dupes.is_empty(),
            "Duplicate route registrations found in lib.rs (RFC 011):\n{}",
            dupes.join("\n")
        );
    }
}
