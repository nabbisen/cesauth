use super::*;
use cesauth_core::admin::types::Role;
use cesauth_core::tenancy::types::{Organization, OrganizationStatus};

fn p() -> AdminPrincipal {
    AdminPrincipal { id: "x".into(), name: None,role: Role::Operations, user_id: None }
}
fn o() -> Organization {
    Organization {
        id: "o-eng".into(), tenant_id: "t-acme".into(),
        slug: "engineering".into(), display_name: "Engineering".into(),
        status: OrganizationStatus::Active, parent_organization_id: None,
        created_at: 0, updated_at: 0,
    }
}

#[test]
fn confirm_warns_on_suspend() {
    let html = confirm_page(&p(), &o(), OrganizationStatus::Suspended, "off-boarding", "tok-1");
    assert!(html.contains("only records the status"));
}

#[test]
fn confirm_no_op_on_same_status() {
    let html = confirm_page(&p(), &o(), OrganizationStatus::Active, "x", "tok-1");
    assert!(html.contains("No change"));
}

#[test]
fn confirm_carries_csrf_token() {
    let html = confirm_page(&p(), &o(), OrganizationStatus::Active, "x", "tok-1");
    // `confirm_page`'s hidden inputs are column-aligned (see its
    // template above: "status"/"reason"/"confirm"/"csrf" each pad
    // out to the same `value=` column), so the literal has more
    // than one space here, unlike `form_page`'s single input below.
    assert!(html.contains(r#"name="csrf"    value="tok-1""#));
}

#[test]
fn form_carries_csrf_token() {
    let html = form_page(&p(), &o(), None, "", None, "tok-1");
    assert!(html.contains(r#"name="csrf" value="tok-1""#));
}
