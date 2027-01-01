//! The tenant page, `/admin/tenancy/tenants/:tid` (RFC 189 §3.5): the tenant,
//! its subscription, and its organizations, groups and members. The actions
//! stand at the part they belong to, and only for a role that may change
//! things.

use cesauth_core::i18n::{
    lookup, organization_status_key, subscription_lifecycle_key, subscription_status_key,
    tenant_membership_role_key, tenant_status_key, Locale, MessageKey,
};
use cesauth_core::routes::tenancy_console as routes;
use cesauth_core::tenancy::console::{SubscriptionView, TenantDetail};
use cesauth_core::tenancy::types::{Group, Organization, TenantMembership, TenantStatus};
use cesauth_core::util::format_unix_as_iso8601;
use leptos::prelude::*;
use leptos_router::hooks::use_params_map;

use super::list::{fetch_page, paged_list, problem_message, ListState, Problem};
use super::load::{load, Loaded};
use crate::app::mounted_locale;

/// Tenant detail (`/admin/tenancy/tenants/:tid`).
#[component]
pub fn TenancyTenantDetail() -> impl IntoView {
    let locale = mounted_locale();
    let params = use_params_map();
    let tid = move || params.with(|p| p.get("tid").unwrap_or_default());
    let data = LocalResource::new(move || {
        let address = routes::tenant_detail_json(&tid());
        async move { load::<TenantDetail>(&address, None).await }
    });

    view! {
        <main lang=locale.bcp47()>
            <h1>{lookup(MessageKey::TenancyTenantDetailPageTitle, locale)}</h1>
            <p><a href=routes::TENANTS>{lookup(MessageKey::TenancyTenantDetailBackLink, locale)}</a></p>
            <Suspense fallback=move || view! { <p aria-busy="true">{lookup(MessageKey::FetchLoading, locale)}</p> }>
                {move || data.get().map(|d| match d {
                    Loaded::Ok(d)     => tenant_page(d, locale),
                    Loaded::NotFound  => view! {
                        <p role="alert">{lookup(MessageKey::TenantNotFound, locale)}</p>
                    }.into_any(),
                    Loaded::SignedOut => problem_message(Problem::SignedOut, locale),
                    Loaded::Failed    => problem_message(Problem::Failed, locale),
                })}
            </Suspense>
        </main>
    }
}

fn tenant_page(d: TenantDetail, locale: Locale) -> AnyView {
    let TenantDetail { tenant, home_users, subscription, can_manage } = d;
    let id = tenant.id.clone();
    let users_keep_access = match tenant.status {
        TenantStatus::Suspended | TenantStatus::Deleted => true,
        TenantStatus::Pending | TenantStatus::Active => false,
    };
    view! {
        {(!can_manage).then(|| view! { <p>{lookup(MessageKey::ConsoleReadOnlyNote, locale)}</p> })}
        {users_keep_access.then(|| view! {
            <p role="status">{lookup(MessageKey::TenantUsersCanStillSignIn, locale)}</p>
        })}
        <section>
            <h2>{lookup(MessageKey::TenantSectionSummary, locale)}</h2>
            <dl>
                <dt>{lookup(MessageKey::ClientsColId, locale)}</dt><dd><code>{tenant.id.clone()}</code></dd>
                <dt>{lookup(MessageKey::TenancyTenantsColSlug, locale)}</dt><dd><code>{tenant.slug.clone()}</code></dd>
                <dt>{lookup(MessageKey::TenancyTenantsColDisplayName, locale)}</dt><dd>{tenant.display_name.clone()}</dd>
                <dt>{lookup(MessageKey::Status, locale)}</dt><dd>{lookup(tenant_status_key(tenant.status), locale)}</dd>
                <dt>{lookup(MessageKey::ClientsColCreatedAt, locale)}</dt><dd>{format_unix_as_iso8601(tenant.created_at)}</dd>
                <dt>{lookup(MessageKey::ColChangedUtc, locale)}</dt><dd>{format_unix_as_iso8601(tenant.updated_at)}</dd>
                <dt>{lookup(MessageKey::TenantHomeUsersLabel, locale)}</dt><dd>{home_users}</dd>
            </dl>
            {action(can_manage, routes::tenant_status(&id), MessageKey::TenancyTenantDetailStatusChangeLink, locale)}
        </section>
        {subscription_section(&id, subscription, can_manage, locale)}
        {organizations_section(&id, can_manage, locale)}
        {groups_section(&id, can_manage, locale)}
        {members_section(id.clone(), can_manage, locale)}
    }.into_any()
}

/// A link to a form, for a role that may send it.
fn action(can_manage: bool, to: String, label: MessageKey, locale: Locale) -> Option<impl IntoView> {
    can_manage.then(|| view! { <p><a href=to>{lookup(label, locale)}</a></p> })
}

fn subscription_section(
    tid: &str, subscription: Option<SubscriptionView>, can_manage: bool, locale: Locale,
) -> impl IntoView {
    let body = match subscription {
        // Plan changes and history need a subscription, and nothing here
        // makes one.
        None => view! { <p>{lookup(MessageKey::TenantNoSubscription, locale)}</p> }.into_any(),
        Some(view) => {
            let SubscriptionView { subscription: s, plan } = view;
            view! {
                <dl>
                    <dt>{lookup(MessageKey::SubscriptionPlanLabel, locale)}</dt>
                    <dd>{plan.display_name}" "<code>{plan.slug}</code></dd>
                    <dt>{lookup(MessageKey::SubscriptionPhaseLabel, locale)}</dt>
                    <dd>{lookup(subscription_lifecycle_key(s.lifecycle), locale)}</dd>
                    <dt>{lookup(MessageKey::Status, locale)}</dt>
                    <dd>{lookup(subscription_status_key(s.status), locale)}</dd>
                    <dt>{lookup(MessageKey::SubscriptionStartedLabel, locale)}</dt>
                    <dd>{format_unix_as_iso8601(s.started_at)}</dd>
                    {s.current_period_end.map(|at| view! {
                        <dt>{lookup(MessageKey::SubscriptionPeriodEndLabel, locale)}</dt><dd>{format_unix_as_iso8601(at)}</dd>
                    })}
                    {s.trial_ends_at.map(|at| view! {
                        <dt>{lookup(MessageKey::SubscriptionTrialEndLabel, locale)}</dt><dd>{format_unix_as_iso8601(at)}</dd>
                    })}
                </dl>
                // Beside the status, so that "Expired" is not read alone.
                <p>{lookup(MessageKey::SubscriptionOnlyLimitsNote, locale)}</p>
                {action(can_manage, routes::tenant_subscription_plan(tid), MessageKey::TenancyTenantDetailPlanChangeLink, locale)}
                {action(can_manage, routes::tenant_subscription_status(tid), MessageKey::SubscriptionStatusChangeLink, locale)}
                <p>
                    <a href=routes::tenant_subscription_history(tid)>
                        {lookup(MessageKey::TenancyTenantDetailSubscriptionHistoryLink, locale)}
                    </a>
                </p>
            }.into_any()
        }
    };
    view! {
        <section>
            <h2>{lookup(MessageKey::TenantAdminSubscription, locale)}</h2>
            {body}
        </section>
    }
}

fn organizations_section(tid: &str, can_manage: bool, locale: Locale) -> impl IntoView {
    let state = RwSignal::new(ListState::<Organization>::new());
    let address = routes::tenant_organizations_json(tid);
    fetch_page(state, address.clone());
    let headers = vec![
        lookup(MessageKey::TenancyTenantsColSlug, locale),
        lookup(MessageKey::TenancyTenantsColDisplayName, locale),
        lookup(MessageKey::Status, locale),
    ];
    let row = move |o: &Organization| view! {
        <tr>
            <td><a href=routes::organization(&o.id)><code>{o.slug.clone()}</code></a></td>
            <td>{o.display_name.clone()}</td>
            <td>{lookup(organization_status_key(o.status), locale)}</td>
        </tr>
    }.into_any();
    view! {
        <section>
            <h2>{lookup(MessageKey::TenantAdminOrganizations, locale)}</h2>
            {action(can_manage, routes::tenant_orgs_new(tid), MessageKey::NewOrganizationLink, locale)}
            {paged_list(state, address, headers, MessageKey::TenantNoOrganizations, row, locale)}
        </section>
    }
}

fn groups_section(tid: &str, can_manage: bool, locale: Locale) -> impl IntoView {
    let state = RwSignal::new(ListState::<Group>::new());
    let address = routes::tenant_groups_json(tid);
    fetch_page(state, address.clone());
    let headers = vec![
        lookup(MessageKey::TenancyTenantsColSlug, locale),
        lookup(MessageKey::TenancyTenantsColDisplayName, locale),
    ];
    let row = |g: &Group| view! {
        <tr>
            <td><code>{g.slug.clone()}</code></td>
            <td>{g.display_name.clone()}</td>
        </tr>
    }.into_any();
    view! {
        <section>
            <h2>{lookup(MessageKey::TenantGroupsHeading, locale)}</h2>
            {action(can_manage, routes::tenant_groups_new(tid), MessageKey::NewGroupLink, locale)}
            {paged_list(state, address, headers, MessageKey::TenantNoGroups, row, locale)}
        </section>
    }
}

fn members_section(tid: String, can_manage: bool, locale: Locale) -> impl IntoView {
    let state = RwSignal::new(ListState::<TenantMembership>::new());
    let address = routes::tenant_members_json(&tid);
    fetch_page(state, address.clone());
    let mut headers = vec![
        lookup(MessageKey::TenantDeletionColUserId, locale),
        lookup(MessageKey::TenantInviteColRole, locale),
        lookup(MessageKey::ColMemberSinceUtc, locale),
    ];
    if can_manage {
        headers.push(lookup(MessageKey::TenantDeletionColActions, locale));
    }
    let add = action(can_manage, routes::tenant_memberships_new(&tid), MessageKey::TenancyTenantDetailAddMemberLink, locale);
    let row = move |m: &TenantMembership| view! {
        <tr>
            <td><a href=routes::user_role_assignments(&m.user_id)><code>{m.user_id.clone()}</code></a></td>
            <td>{lookup(tenant_membership_role_key(m.role), locale)}</td>
            <td>{format_unix_as_iso8601(m.joined_at)}</td>
            {can_manage.then(|| view! {
                <td>
                    <a href=routes::tenant_membership_delete(&tid, &m.user_id)>
                        {lookup(MessageKey::MemberRemoveLink, locale)}
                    </a>
                </td>
            })}
        </tr>
    }.into_any();
    view! {
        <section>
            <h2>{lookup(MessageKey::SidebarGroupMembers, locale)}</h2>
            <p>{lookup(MessageKey::TenantMembersNote, locale)}</p>
            {add}
            {paged_list(state, address, headers, MessageKey::TenantNoMembers, row, locale)}
        </section>
    }
}
