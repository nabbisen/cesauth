//! Leptos application root with client-side router.
//!
//! The `App` component is the single mount point for the Leptos CSR
//! bundle.  It owns the `<Router>` and declares every client-side
//! route.  Routes are added here as screens are migrated from the
//! old string-template layer.
//!
//! ## Route ownership
//!
//! `leptos_router` handles URL parsing and renders the matching
//! `<Route>` component.  It does not navigate: every page is an address
//! the Worker answers, and a click on a link loads it from there
//! ([`leave_links_to_the_browser`]).  A link is therefore only for going
//! somewhere; something that acts on the page is a `<button>`.
//!
//! ## Adding a new screen
//!
//! 1. Create `crates/frontend/src/pages/<screen>.rs`.
//! 2. Add `pub mod <screen>;` to `crates/frontend/src/pages/mod.rs`.
//! 3. Add a `<Route path=path!(…) view=…/>` entry below. `leptos_router`
//!    0.8 requires the `path!()` macro, not a bare `&str` — a bare string
//!    literal fails to compile (RFC 127).
//! 4. Add/update the corresponding backend route to return the Leptos
//!    HTML shell instead of the old string template.

use leptos::prelude::*;
use leptos_router::components::{Router, Routes, Route};
use leptos_router::path;

use crate::pages::login::Login;
use crate::pages::operator::{
    audit::ConsoleAudit,
    audit_chain::ConsoleAuditChain,
    clients::ConsoleClients,
    console::{
        ConsoleAlerts, ConsoleConfig,
        ConsoleCost, ConsoleOperations, ConsoleOverview, ConsoleSafety,
        ConsoleTokens,
    },
    tenancy::{TenancyOverview, TenancyTenantDetail, TenancyTenants},
};
use crate::pages::security_center::SecurityCenter;
use crate::pages::sessions::Sessions;
use crate::pages::tenant_admin::{
    forms::{AddTenantMember, NewOrganization},
    invitations::TenantInvitations,
    organizations::TenantOrganizations,
    overview::TenantOverview,
    subscription::TenantSubscription,
    users::TenantUsers,
};
use crate::pages::totp::{TotpDisable, TotpEnroll};

// ─── Mount-time locale ───────────────────────────────────────────────────────

/// Reads `document.documentElement.lang` once and maps it to a
/// `Locale` via `Locale::from_primary_subtag` (region/script subtags
/// stripped, case-insensitive). Plain state, not a reactive context:
/// RFC 180 §5 bars building a live locale switcher or a reactive
/// locale context for the R2b shells/components — this only gives a
/// future caller an initial value to pass into their `locale` props.
/// Falls back to `Locale::default()` when `lang` is absent or
/// unrecognised. Not yet called anywhere — the R2b components it
/// would feed are dormant until R3 wires them to routes.
pub fn mounted_locale() -> cesauth_core::i18n::Locale {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
        .and_then(|el| el.get_attribute("lang"))
        .and_then(|lang| cesauth_core::i18n::Locale::from_primary_subtag(&lang))
        .unwrap_or_default()
}

// ─── Links ───────────────────────────────────────────────────────────────────

/// Links are the browser's, not the router's (RFC 189 §3.1).
///
/// The Worker checks the sign-in, chooses the language and sets the title of
/// every page, and many pages are not in the router at all. `leptos_router`
/// listens for clicks on `window`; this listener sits on `document`, which a
/// click reaches first, and stops a click on a link there. The browser then
/// follows the link as usual.
///
/// `on:click` handlers are not affected: Leptos puts them on their own
/// elements. Its `delegation` feature, which would move them to `window`, is
/// off, and turning it on would silence a handler inside a link.
fn leave_links_to_the_browser() {
    use wasm_bindgen::{closure::Closure, JsCast};

    let listener = Closure::<dyn Fn(web_sys::Event)>::new(|ev: web_sys::Event| {
        let on_a_link = ev.target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .and_then(|el| el.closest("a[href]").ok().flatten())
            .is_some();
        if on_a_link {
            ev.stop_propagation();
        }
    });
    web_sys::window()
        .and_then(|w| w.document())
        .expect("no `document` — not running in a browser")
        .add_event_listener_with_callback("click", listener.as_ref().unchecked_ref())
        .expect("could not add the link listener");
    // It lives as long as the page does.
    listener.forget();
}

// ─── Root component ──────────────────────────────────────────────────────────

/// Root Leptos component — mounted by `leptos_start()` in `lib.rs`.
#[component]
pub fn App() -> impl IntoView {
    leave_links_to_the_browser();

    view! {
        <Router>
            <Routes fallback=|| view! { <NotFound/> }>
                // ── Migrated screens (Phase C) ───────────────────────
                <Route path=path!("/")                         view=Login />
                <Route path=path!("/login")                    view=Login />
                <Route path=path!("/me/security")              view=SecurityCenter />
                <Route path=path!("/me/security/sessions")     view=Sessions />
                <Route path=path!("/me/security/totp/enroll")  view=TotpEnroll />
                // "/me/security/totp/verify" — RFC 143: server-rendered,
                // no CSR route. See crates/backend/src/routes/me/totp/verify.rs.
                <Route path=path!("/me/security/totp/disable") view=TotpDisable />

                // ── Tenant admin ──────────────────────────────────
                <Route path=path!("/admin/t/:slug")                   view=TenantOverview />
                <Route path=path!("/admin/t/:slug/users")             view=TenantUsers />
                <Route path=path!("/admin/t/:slug/organizations")     view=TenantOrganizations />
                <Route path=path!("/admin/t/:slug/subscription")      view=TenantSubscription />
                <Route path=path!("/admin/t/:slug/invitations")       view=TenantInvitations />
                <Route path=path!("/admin/t/:slug/organizations/new") view=NewOrganization />
                <Route path=path!("/admin/t/:slug/memberships/new")   view=AddTenantMember />
                // ── System operator console ───────────────────────
                <Route path=path!("/admin/console")             view=ConsoleOverview />
                <Route path=path!("/admin/console/operations")  view=ConsoleOperations />
                <Route path=path!("/admin/console/audit")       view=ConsoleAudit />
                <Route path=path!("/admin/console/audit/chain") view=ConsoleAuditChain />
                <Route path=path!("/admin/console/safety")      view=ConsoleSafety />
                <Route path=path!("/admin/console/cost")        view=ConsoleCost />
                <Route path=path!("/admin/console/tokens")      view=ConsoleTokens />
                <Route path=path!("/admin/console/alerts")      view=ConsoleAlerts />
                <Route path=path!("/admin/console/config")      view=ConsoleConfig />
                <Route path=path!("/admin/console/clients")     view=ConsoleClients />
                // ── Tenancy console ───────────────────────────────
                <Route path=path!("/admin/tenancy")              view=TenancyOverview />
                <Route path=path!("/admin/tenancy/tenants")      view=TenancyTenants />
                <Route path=path!("/admin/tenancy/tenants/:tid") view=TenancyTenantDetail />
            </Routes>
        </Router>
    }
}

// ─── 404 fallback ────────────────────────────────────────────────────────────

#[component]
fn NotFound() -> impl IntoView {
    view! {
        <main>
            <h1>"Page not found"</h1>
            <p><a href="/">"Return to sign-in"</a></p>
        </main>
    }
}
