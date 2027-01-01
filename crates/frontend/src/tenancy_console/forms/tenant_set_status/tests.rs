use super::*;
use cesauth_core::admin::types::Role;
use cesauth_core::tenancy::types::{Tenant, TenantStatus};

fn p() -> AdminPrincipal {
    AdminPrincipal { id: "x".into(), name: None,role: Role::Operations, user_id: None }
}
fn t() -> Tenant {
    Tenant {
        id: "t-acme".into(), slug: "acme".into(),
        display_name: "Acme Corp".into(),
        status: TenantStatus::Active, created_at: 0, updated_at: 0,
    }
}

#[test]
fn form_renders_three_target_options() {
    let html = form_page(&p(), &t(), None, "", None, "tok-1");
    assert!(html.contains(r#"value="active""#));
    assert!(html.contains(r#"value="suspended""#));
    assert!(html.contains(r#"value="deleted""#));
    assert!(!html.contains("sign-ins refused"), "no status stops sign-ins today");
}

#[test]
fn confirm_page_warns_on_suspend() {
    let html = confirm_page(&p(), &t(), TenantStatus::Suspended, "policy violation", "tok-1");
    assert!(html.contains("does not stop sign-ins"));
    assert!(!html.contains("refuses sign-ins"));
    assert!(html.contains("no organizations can be added"));
    assert!(html.contains("policy violation"));
    assert!(html.contains(r#"value="confirm" value="yes""#) ||
            html.contains(r#"name="confirm" value="yes""#),
        "apply form must carry confirm=yes hidden field");
}

#[test]
fn confirm_page_warns_on_delete() {
    let html = confirm_page(&p(), &t(), TenantStatus::Deleted, "wind-down", "tok-1");
    assert!(html.contains("still shows the tenant, marked as deleted"));
    assert!(html.contains("does not stop sign-ins"));
    assert!(html.contains("To restore it, set its status to active."));
    assert!(!html.contains("hidden from the list"));
    assert!(!html.contains('`'), "the sentence is printed as it is");
}

#[test]
fn confirm_page_no_op_on_same_status() {
    // Operator picks "active" while current is already "active":
    // the page must render a "no change" notice rather than
    // imply something destructive will happen.
    let html = confirm_page(&p(), &t(), TenantStatus::Active, "x", "tok-1");
    assert!(html.contains("No change"));
}

#[test]
fn reason_is_html_escaped_on_confirm_page() {
    let html = confirm_page(&p(), &t(), TenantStatus::Suspended, "<b>bad</b>", "tok-1");
    assert!(!html.contains("<b>bad</b>"),
        "raw HTML in reason must be escaped");
    assert!(html.contains("&lt;b&gt;bad&lt;/b&gt;"));
}
