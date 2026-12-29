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
///
/// A token the browser already holds is returned as it is, with no new
/// cookie, so that opening a second sign-in tab does not break the form in
/// the first. The `__Host-` prefix keeps another host from planting one.
pub async fn login_json<D>(req: Request, _ctx: RouteContext<D>) -> Result<Response> {
    let cookies = req.headers().get("cookie").ok().flatten().unwrap_or_default();
    let held = csrf::extract_from_cookie_header(&cookies).filter(|t| csrf::is_well_formed(t));
    let (token, new_cookie) = match held {
        Some(token) => (token.to_owned(), None),
        None        => {
            let (token, cookie) = csrf::mint_csrf()?;
            (token, Some(cookie))
        }
    };
    let mut resp = Response::from_json(&serde_json::json!({ "csrf_token": token }))?;
    if let Some(cookie) = new_cookie {
        csrf::attach_csrf_cookie(&mut resp, &cookie);
    }
    let _ = resp.headers_mut().set("cache-control", "no-store");
    Ok(resp)
}
