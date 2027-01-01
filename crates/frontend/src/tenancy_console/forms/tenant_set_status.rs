//! Tenant status change form with preview/confirm.
//!
//! Two phases:
//!
//! 1. **Form** — `GET /admin/tenancy/tenants/:tid/status` shows
//!    radio buttons for the target status (active / suspended /
//!    deleted) and a free-text reason. Submitting POSTs to the
//!    same URL.
//!
//! 2. **Confirm** — the POST handler (without `confirm=yes`) renders
//!    the same page with a diff banner ("change FROM `active` TO
//!    `suspended` because <reason>") and an Apply button. The
//!    Apply button POSTs again with `confirm=yes`, which commits.
//!
//! The confirm step is mandatory because status changes affect every
//! user in the tenant and the v0.7.0 audit trail records who made
//! the change. We want operators to read what they're about to do
//! before they click.

use crate::escape;
use cesauth_core::admin::types::AdminPrincipal;
use cesauth_core::i18n::{lookup, tenant_status_key, Locale, MessageKey};
use cesauth_core::routes::tenancy_console as routes;
use cesauth_core::tenancy::types::{Tenant, TenantStatus};

use super::super::frame::{tenancy_console_frame, TenancyConsoleTab};

/// Stage 1: empty form. `reason_default` lets us pre-fill on
/// re-render after a validation error.
pub fn form_page(
    principal:      &AdminPrincipal,
    tenant:         &Tenant,
    selected_status: Option<TenantStatus>,
    reason_default: &str,
    error:          Option<&str>,
    csrf:           &str,
) -> String {
    let title = format!("Tenant status: {}", tenant.slug);
    let body = format!(
        "{back}\n{summary}\n{error}\n{form}",
        back    = back_link(&tenant.id),
        summary = render_summary(tenant),
        error   = render_error(error),
        form    = render_form(tenant, selected_status, reason_default, csrf),
    );
    tenancy_console_frame(&title, principal.role, principal.name.as_deref(), TenancyConsoleTab::Tenants, &body)
}

/// Stage 2: confirm page after the operator picked a target.
pub fn confirm_page(
    principal:   &AdminPrincipal,
    tenant:      &Tenant,
    target:      TenantStatus,
    reason:      &str,
    csrf:        &str,
) -> String {
    let title = format!("Confirm tenant status: {}", tenant.slug);
    let body = format!(
        "{back}\n{diff}\n{apply}",
        back  = back_link(&tenant.id),
        diff  = render_diff(tenant, target, reason),
        apply = render_apply_form(&tenant.id, target, reason, csrf),
    );
    tenancy_console_frame(&title, principal.role, principal.name.as_deref(), TenancyConsoleTab::Tenants, &body)
}

// -------------------------------------------------------------------------
// Fragments
// -------------------------------------------------------------------------

fn back_link(tenant_id: &str) -> String {
    format!(
        r#"<p><a href="{url}">← Back to tenant detail</a></p>"#,
        // RFC 108 escape contract.
        url = escape(&routes::tenant(tenant_id)),
    )
}

fn render_summary(t: &Tenant) -> String {
    format!(
        r##"<section aria-label="Tenant">
  <table>
    <tbody>
      <tr><th scope="row">Slug</th><td><code>{slug}</code></td></tr>
      <tr><th scope="row">Current status</th><td>{badge}</td></tr>
    </tbody>
  </table>
</section>"##,
        slug  = escape(&t.slug),
        badge = render_status_badge(t.status),
    )
}

fn render_error(error: Option<&str>) -> String {
    match error {
        None => String::new(),
        Some(msg) => format!(
            r#"<section aria-label="Error">
  <p role="status" class="critical"><span class="badge critical">error</span> {msg}</p>
</section>"#,
            msg = escape(msg),
        ),
    }
}

fn render_form(t: &Tenant, selected: Option<TenantStatus>, reason: &str, csrf: &str) -> String {
    let s = selected.unwrap_or(t.status);
    format!(
        r##"<section aria-label="Status change form">
  <form method="post" action="{action_url}">
    <fieldset>
      <legend>Target status</legend>
      <p>{ra} <label for="s_active">    <code>active</code> — visible and usable</label></p>
      <p>{rs} <label for="s_suspended"> <code>suspended</code> — data is kept; does not stop sign-ins</label></p>
      <p>{rd} <label for="s_deleted">   <code>deleted</code> — data is kept; does not stop sign-ins</label></p>
    </fieldset>
    <p>
      <label for="reason">Reason (recorded in audit log)</label><br>
      <input id="reason" name="reason" type="text" required maxlength="200" value="{reason}" style="width: 30em;">
    </p>
    <input type="hidden" name="csrf" value="{csrf}">
    <p><button type="submit">Preview change</button></p>
  </form>
</section>"##,
        // RFC 108 escape contract.
        action_url = escape(&routes::tenant_status(&t.id)),
        reason = escape(reason),
        csrf = escape(csrf),
        ra = radio("status", "active",    s == TenantStatus::Active,    "s_active"),
        rs = radio("status", "suspended", s == TenantStatus::Suspended, "s_suspended"),
        rd = radio("status", "deleted",   s == TenantStatus::Deleted,   "s_deleted"),
    )
}

/// The label of a tenant's status.
fn render_status_badge(s: TenantStatus) -> String {
    let class = match s {
        TenantStatus::Active    => "badge ok",
        TenantStatus::Suspended => "badge warn",
        TenantStatus::Pending   => "badge",
        TenantStatus::Deleted   => "badge critical",
    };
    format!(r#"<span class="{class}">{}</span>"#, text(tenant_status_key(s)))
}

fn radio(name: &str, value: &str, checked: bool, id: &str) -> String {
    let c = if checked { " checked" } else { "" };
    format!(
        r#"<input type="radio" id="{id}" name="{name}" value="{value}"{c}>"#
    )
}

/// A sentence of the catalogue in one of these forms, which are English.
pub(super) fn text(key: MessageKey) -> String {
    escape(lookup(key, Locale::En))
}

/// What the change does, as a warning. `badge` is the class of the label.
pub(super) fn status_warning(badge: &str, label: &str, key: MessageKey) -> String {
    format!(
        r#"<p role="status" class="critical"><span class="badge {badge}">{label}</span> {text}</p>"#,
        text = text(key),
    )
}

fn render_diff(t: &Tenant, target: TenantStatus, reason: &str) -> String {
    let same = t.status == target;
    let warning = if same {
        format!(r#"<p class="muted">{}</p>"#, text(MessageKey::TenantStatusUnchangedStillRecorded))
    } else {
        match target {
            TenantStatus::Active    => String::new(),
            TenantStatus::Suspended => status_warning("warn", "caution", MessageKey::TenantSuspendWarning),
            TenantStatus::Deleted   => status_warning("critical", "danger", MessageKey::TenantDeleteWarning),
            TenantStatus::Pending   => String::new(),
        }
    };
    format!(
        r##"<section aria-label="Diff">
  <h2>Change to apply</h2>
  <table>
    <tbody>
      <tr><th scope="row">Tenant</th>          <td><code>{slug}</code></td></tr>
      <tr><th scope="row">Status (current)</th><td>{from_badge}</td></tr>
      <tr><th scope="row">Status (target)</th> <td>{to_badge}</td></tr>
      <tr><th scope="row">Reason</th>          <td>{reason}</td></tr>
    </tbody>
  </table>
  {warning}
</section>"##,
        slug       = escape(&t.slug),
        from_badge = render_status_badge(t.status),
        to_badge   = render_status_badge(target),
        reason     = escape(reason),
    )
}

fn render_apply_form(tenant_id: &str, target: TenantStatus, reason: &str, csrf: &str) -> String {
    let target_str = match target {
        TenantStatus::Active    => "active",
        TenantStatus::Suspended => "suspended",
        TenantStatus::Deleted   => "deleted",
        TenantStatus::Pending   => "pending",
    };
    format!(
        r##"<section aria-label="Apply">
  <form class="danger" method="post" action="{action_url}">
    <input type="hidden" name="status" value="{target}">
    <input type="hidden" name="reason" value="{reason}">
    <input type="hidden" name="confirm" value="yes">
    <input type="hidden" name="csrf" value="{csrf}">
    <p><button type="submit">Apply change</button></p>
  </form>
</section>"##,
        // RFC 108 escape contract.
        action_url = escape(&routes::tenant_status(tenant_id)),
        target = target_str,
        reason = escape(reason),
        csrf = escape(csrf),
    )
}

#[cfg(test)]
mod tests;
