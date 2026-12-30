//! `GET /admin/tenancy/tenants/:tid/organizations/new` — create-organization form.
//!
//! One-click submit (no preview). The destructive operation is
//! organization status change, which has its own preview/confirm flow.

use crate::escape;
use cesauth_core::i18n::MessageKey;
use super::tenant_set_status::text;
use cesauth_core::admin::types::AdminPrincipal;
use cesauth_core::routes::tenancy_console as routes;
use cesauth_core::tenancy::types::Tenant;

use super::super::frame::{tenancy_console_frame, TenancyConsoleTab};

pub fn organization_create_form(
    principal:    &AdminPrincipal,
    tenant:       &Tenant,
    slug:         &str,
    display_name: &str,
    error:        Option<&str>,
    csrf:         &str,
) -> String {
    let title = format!("New organization in: {}", tenant.slug);
    let body = format!(
        r##"<p><a href="{back_url}">← Back to tenant detail</a></p>
{error}
<section aria-label="New organization form">
  <form method="post" action="{action_url}">
    <table>
      <tbody>
        <tr>
          <th scope="row"><label for="slug">Slug</label></th>
          <td><input id="slug" name="slug" type="text" required pattern="[a-z0-9][a-z0-9-]*" value="{slug}"></td>
        </tr>
        <tr>
          <th scope="row"><label for="display_name">Display name</label></th>
          <td><input id="display_name" name="display_name" type="text" required value="{name}"></td>
        </tr>
      </tbody>
    </table>
    <input type="hidden" name="csrf" value="{csrf}">
    <p><button type="submit">Create organization</button></p>
  </form>
</section>
<section aria-label="Help" class="muted">
  <h3>Notes</h3>
  <ul>
    <li>The slug is unique within the tenant. It cannot be changed later.</li>
    <li>The new organization starts in <code>active</code> status.</li>
    <li>{members}</li>
    <li>{limit}</li>
  </ul>
</section>"##,
        // RFC 108 escape contract.
        back_url   = escape(&routes::tenant(&tenant.id)),
        action_url = escape(&routes::tenant_orgs_new(&tenant.id)),
        csrf = escape(csrf),
        members = text(MessageKey::OrganizationMembersAddedOnItsPage),
        limit = text(MessageKey::OrganizationLimitNote),
        error = match error {
            None => String::new(),
            Some(msg) => format!(
                r#"<section aria-label="Error"><p role="status" class="critical"><span class="badge critical">error</span> {msg}</p></section>"#,
                msg = escape(msg),
            ),
        },
        slug  = escape(slug),
        name  = escape(display_name),
    );
    tenancy_console_frame(&title, principal.role, principal.name.as_deref(), TenancyConsoleTab::Tenants, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cesauth_core::admin::types::Role;
    use cesauth_core::tenancy::types::{Tenant, TenantStatus};

    fn p() -> AdminPrincipal {
        AdminPrincipal { id: "x".into(), name: None,role: Role::Operations, user_id: None }
    }
    fn t() -> Tenant {
        Tenant {
            id: "t-acme".into(), slug: "acme".into(),
            display_name: "Acme".into(),
            status: TenantStatus::Active, created_at: 0, updated_at: 0,
        }
    }

    #[test]
    fn form_action_includes_tenant_id() {
        let html = organization_create_form(&p(), &t(), "", "", None, "tok-1");
        assert!(html.contains(r#"action="/admin/tenancy/tenants/t-acme/organizations/new""#));
    }

    #[test]
    fn help_says_what_the_form_does_at_the_limit() {
        let html = organization_create_form(&p(), &t(), "", "", None, "tok-1");
        assert!(html.contains("the form says so and creates nothing"));
        assert!(!html.contains("409"));
        assert!(!html.contains("/api/v1"));
    }
}
