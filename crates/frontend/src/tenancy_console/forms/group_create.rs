//! Group create form (one-click).
//!
//! `parent_kind` is fixed by the URL: tenant-scoped groups under
//! `/admin/tenancy/tenants/:tid/groups/new`, organization-scoped groups
//! under `/admin/tenancy/organizations/:oid/groups/new`. The HTML form
//! itself doesn't ask for parent_kind because it's already encoded
//! in the URL.

use crate::escape;
use cesauth_core::i18n::MessageKey;
use super::tenant_set_status::text;
use cesauth_core::admin::types::AdminPrincipal;
use cesauth_core::routes::tenancy_console as routes;

use super::super::frame::{tenancy_console_frame, TenancyConsoleTab};

/// Render a tenant-scoped group create form.
pub fn for_tenant(
    principal:    &AdminPrincipal,
    tenant_id:    &str,
    tenant_slug:  &str,
    slug:         &str,
    display_name: &str,
    error:        Option<&str>,
    csrf:         &str,
) -> String {
    render(principal,
        &format!("New group in tenant: {tenant_slug}"),
        // RFC 108 escape contract: catalog builders return raw URLs;
        // `render` embeds them verbatim in href/action attrs, so we
        // escape here at the construction site.
        &escape(&routes::tenant(tenant_id)),
        &escape(&routes::tenant_groups_new(tenant_id)),
        MessageKey::GroupSlugUniqueInTenant,
        &format!("tenant <code>{}</code>", escape(tenant_slug)),
        slug, display_name, error, csrf,
    )
}

/// Render an org-scoped group create form.
pub fn for_organization(
    principal:    &AdminPrincipal,
    org_id:       &str,
    org_slug:     &str,
    slug:         &str,
    display_name: &str,
    error:        Option<&str>,
    csrf:         &str,
) -> String {
    render(principal,
        &format!("New group in organization: {org_slug}"),
        &escape(&routes::organization(org_id)),
        &escape(&routes::organization_groups_new(org_id)),
        MessageKey::GroupSlugUniqueInOrganization,
        &format!("organization <code>{}</code>", escape(org_slug)),
        slug, display_name, error, csrf,
    )
}

fn render(
    principal:   &AdminPrincipal,
    title:       &str,
    back_href:   &str,
    form_action: &str,
    slug_rule:   MessageKey,
    parent_html: &str,
    slug:        &str,
    display_name:&str,
    error:       Option<&str>,
    csrf:        &str,
) -> String {
    let body = format!(
        r##"<p><a href="{back}">← Back</a></p>
{error}
<section aria-label="New group form">
  <p>Creating in {parent_html}.</p>
  <form method="post" action="{action}">
    <table><tbody>
      <tr>
        <th scope="row"><label for="slug">Slug</label></th>
        <td><input id="slug" name="slug" type="text" required pattern="[a-z0-9][a-z0-9-]*" value="{slug}"></td>
      </tr>
      <tr>
        <th scope="row"><label for="display_name">Display name</label></th>
        <td><input id="display_name" name="display_name" type="text" required value="{name}"></td>
      </tr>
    </tbody></table>
    <input type="hidden" name="csrf" value="{csrf}">
    <p><button type="submit">Create group</button></p>
  </form>
</section>
<section aria-label="Help" class="muted">
  <h3>Notes</h3>
  <ul>
    <li>{slug_rule}</li>
    <li>The new group has no members.</li>
    <li>{limit}</li>
  </ul>
</section>"##,
        back   = back_href,
        action = form_action,
        slug   = escape(slug),
        name   = escape(display_name),
        csrf   = escape(csrf),
        slug_rule = text(slug_rule),
        limit  = text(MessageKey::GroupLimitNote),
        error  = match error {
            None    => String::new(),
            Some(m) => format!(
                r#"<section aria-label="Error"><p role="status" class="critical"><span class="badge critical">error</span> {m}</p></section>"#,
                m = escape(m),
            ),
        },
    );
    tenancy_console_frame(title, principal.role, principal.name.as_deref(), TenancyConsoleTab::Tenants, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cesauth_core::admin::types::Role;

    fn p() -> AdminPrincipal {
        AdminPrincipal { id: "x".into(), name: None,role: Role::Operations, user_id: None }
    }

    #[test]
    fn tenant_form_action_is_tenant_scoped() {
        let html = for_tenant(&p(), "t-acme", "acme", "", "", None, "tok-1");
        assert!(html.contains(r#"action="/admin/tenancy/tenants/t-acme/groups/new""#));
        assert!(html.contains("acme"));
    }

    #[test]
    fn help_names_where_the_slug_is_unique_and_no_api() {
        let tenant = for_tenant(&p(), "t", "acme", "", "", None, "tok-1");
        assert!(tenant.contains("among the groups directly under the tenant"));
        let org = for_organization(&p(), "o", "eng", "", "", None, "tok-1");
        assert!(org.contains("unique within the organization"));
        for html in [tenant, org] {
            assert!(html.contains("the form says so and creates nothing"));
            assert!(!html.contains("409"));
            assert!(!html.contains("/api/v1"));
        }
    }

    #[test]
    fn organization_form_action_is_org_scoped() {
        let html = for_organization(&p(), "o-eng", "engineering", "", "", None, "tok-1");
        assert!(html.contains(r#"action="/admin/tenancy/organizations/o-eng/groups/new""#));
        assert!(html.contains("engineering"));
    }
}
