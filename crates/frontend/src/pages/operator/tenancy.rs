//! Tenancy management console components (`/admin/tenancy/*`).
//!
//! Converted to a negotiated locale by RFC 185 §5.3 screen 3, following
//! screen 1's own pattern exactly: the server resolves `Locale` from
//! `Accept-Language` and emits it as `<html lang>`
//! (`routes/admin/tenancy_console/*.rs`); each component here reads it
//! back once, at mount, via [`crate::app::mounted_locale`] — there is no
//! other channel a CSR component has to learn the locale the server
//! negotiated (D5). Each `<main lang>` below follows the same value: an
//! element-level `lang` left at a hardcoded `"ja"` would win over
//! `<html lang>` for that component's entire subtree and silently defeat
//! the conversion (the same `<main lang>` trap screen 1's handoff named).
//!
//! The overview and the tenant list are here, the tenant page is in
//! `tenant`. Every list is the one in `list`, and every read goes through
//! `load` (RFC 189).

use leptos::prelude::*;
use cesauth_core::i18n::{lookup, tenant_status_key, Locale, MessageKey};
use cesauth_core::routes::tenancy_console as routes;
use cesauth_core::tenancy::console::Overview;
use cesauth_core::tenancy::types::{Tenant, TenantStatus};

use crate::app::mounted_locale;
use load::Loaded;

mod list;
mod load;
mod tenant;
#[cfg(test)]
mod tests;

pub use tenant::TenancyTenantDetail;

// ─── Tenancy overview (/admin/tenancy) ───────────────────────────────────────

/// Tenancy management overview (`/admin/tenancy`): tenants by status.
#[component]
pub fn TenancyOverview() -> impl IntoView {
    let locale = mounted_locale();
    let data = LocalResource::new(|| load::load::<Overview>(routes::OVERVIEW_JSON, None));

    view! {
        <main lang=locale.bcp47()>
            <h1>{lookup(MessageKey::TenancyOverviewPageTitle, locale)}</h1>
            <nav>
                <ul>
                    <li><a href=routes::TENANTS>{lookup(MessageKey::TenancyTenantsPageTitle, locale)}</a></li>
                    <li><a href="/admin/console">{lookup(MessageKey::OperatorConsoleBackLink, locale)}</a></li>
                </ul>
            </nav>
            <Suspense fallback=move || view! { <p aria-busy="true">{lookup(MessageKey::FetchLoading, locale)}</p> }>
                {move || data.get().map(|d| match d {
                    Loaded::Ok(overview) => numbers(overview, locale),
                    Loaded::SignedOut => list::problem_message(list::Problem::SignedOut, locale),
                    Loaded::NotFound | Loaded::Failed => list::problem_message(list::Problem::Failed, locale),
                })}
            </Suspense>
        </main>
    }
}

/// The four numbers and their sum. There is a table only when all were read.
fn numbers(overview: Overview, locale: Locale) -> AnyView {
    let rows = [
        (TenantStatus::Pending,   overview.pending),
        (TenantStatus::Active,    overview.active),
        (TenantStatus::Suspended, overview.suspended),
        (TenantStatus::Deleted,   overview.deleted),
    ];
    view! {
        {may_create(overview.can_manage, locale)}
        <table>
            <thead><tr>
                <th scope="col">{lookup(MessageKey::Status, locale)}</th>
                <th scope="col">{lookup(MessageKey::TenancyOverviewCountColumn, locale)}</th>
            </tr></thead>
            <tbody>
                {rows.into_iter().map(|(status, n)| view! {
                    <tr><th scope="row">{lookup(tenant_status_key(status), locale)}</th><td>{n}</td></tr>
                }).collect::<Vec<_>>()}
            </tbody>
            <tfoot>
                <tr><th scope="row">{lookup(MessageKey::TenancyOverviewTotal, locale)}</th><td>{overview.total}</td></tr>
            </tfoot>
        </table>
    }.into_any()
}

/// "Create tenant", or the sentence that the role can only look.
fn may_create(can_manage: bool, locale: Locale) -> AnyView {
    if can_manage {
        view! {
            <p><a href=routes::TENANTS_NEW>{lookup(MessageKey::TenancyCreateTenantLink, locale)}</a></p>
        }.into_any()
    } else {
        view! { <p>{lookup(MessageKey::ConsoleReadOnlyNote, locale)}</p> }.into_any()
    }
}

// ─── Tenants list (/admin/tenancy/tenants) ───────────────────────────────────

/// Tenant list (`/admin/tenancy/tenants`).
#[component]
pub fn TenancyTenants() -> impl IntoView {
    let locale = mounted_locale();
    let state = RwSignal::new(list::ListState::<Tenant>::new());
    list::fetch_page(state, routes::TENANTS_JSON.to_owned());
    let headers = vec![
        lookup(MessageKey::TenancyTenantsColSlug, locale),
        lookup(MessageKey::TenancyTenantsColDisplayName, locale),
        lookup(MessageKey::Status, locale),
        // Round 2 §4: reuses ClientsColCreatedAt rather than a second
        // "Created" wording for the same formatter's output.
        lookup(MessageKey::ClientsColCreatedAt, locale),
        lookup(MessageKey::ClientsColId, locale),
        lookup(MessageKey::TenantDeletionColActions, locale),
    ];
    let row = move |t: &Tenant| view! {
        <tr>
            <td><code>{t.slug.clone()}</code></td>
            <td>{t.display_name.clone()}</td>
            <td>{lookup(tenant_status_key(t.status), locale)}</td>
            <td>{cesauth_core::util::format_unix_as_iso8601(t.created_at)}</td>
            <td><code>{t.id.clone()}</code></td>
            <td>
                <a href=routes::tenant(&t.id)>
                    {lookup(MessageKey::TenancyTenantsRowDetailLink, locale)}
                </a>
            </td>
        </tr>
    }.into_any();
    // The first page says whether this role may create a tenant.
    let can_manage = move || state.with(|s| s.can_manage);

    view! {
        <main lang=locale.bcp47()>
            <h1>{lookup(MessageKey::TenancyTenantsPageTitle, locale)}</h1>
            <p><a href=routes::ROOT>{lookup(MessageKey::TenancyTenantsBackLink, locale)}</a></p>
            {move || can_manage().map(|may| may_create(may, locale))}
            {list::paged_list(state, routes::TENANTS_JSON.to_owned(), headers, MessageKey::TenancyTenantsEmpty, row, locale)}
        </main>
    }
}
