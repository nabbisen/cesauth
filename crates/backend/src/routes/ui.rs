//! UI routes.
//!
//! `GET /` and `GET /login`, which both render the login page, and
//! `GET /login.json`, which gives that page its CSRF token. Kept in its own module so that adding more
//! pages later (error, post-verify landing, admin console) is a matter
//! of dropping a new handler here rather than touching route plumbing.
//!
//! ## `next` handling (v0.31.0 P1-A)
//!
//! When a `/me/*` page redirects an unauthenticated user here, it
//! attaches `?next=<base64url(target)>`. We validate (reusing
//! `me::auth::decode_and_validate_next`) and on success stash the
//! encoded value in `__Host-cesauth_login_next`. After the user
//! signs in, `complete_auth_post_gate` reads the cookie and lands
//! them at the validated target.

use worker::{Request, Response, Result, RouteContext};

use crate::csrf;


/// `GET /` and `GET /login` — Leptos shell for the login page.
///
/// No session check; the login page is always public.  The Leptos
/// `Login` component renders the email form and the passkey button.
pub async fn login<D>(req: Request, ctx: RouteContext<D>) -> Result<Response> {
    crate::routes::leptos_shell::leptos_html_shell(
        &req, &ctx.env, "Sign in — cesauth", cesauth_core::i18n::Locale::En,
    ).await
}

/// `GET /login.json` — `{ csrf_token }` and the matching cookie, for the
/// email form on the login page.
pub async fn login_json<D>(_req: Request, _ctx: RouteContext<D>) -> Result<Response> {
    let (token, cookie) = csrf::mint_csrf()?;
    let mut resp = Response::from_json(&serde_json::json!({ "csrf_token": token }))?;
    csrf::attach_csrf_cookie(&mut resp, &cookie);
    let _ = resp.headers_mut().set("cache-control", "no-store");
    Ok(resp)
}
