use super::*;
use cesauth_core::admin::types::Role;

fn p() -> AdminPrincipal {
    AdminPrincipal { id: "x".into(), name: None,role: Role::Operations, user_id: None }
}

#[test]
fn tenant_remove_action_includes_user_id() {
    let html = for_tenant(&p(), "t-acme", "acme", "u-alice", TenantMembershipRole::Owner, "tok-1");
    assert!(html.contains(r#"action="/admin/tenancy/tenants/t-acme/memberships/u-alice/delete""#));
    assert!(html.contains("<td>Owner</td>"), "the role in words");
}

#[test]
fn removal_takes_no_permission_away() {
    let html = for_tenant(&p(), "t", "x", "u", TenantMembershipRole::Member, "tok-1");
    assert!(html.contains("removes the membership only"));
    assert!(!html.contains("loses access"));
}

#[test]
fn group_remove_omits_role_row() {
    let html = for_group(&p(), "g-1", "all-staff", "t-acme", "u-alice", "tok-1");
    assert!(!html.contains("Role being removed"),
        "group membership has no role field");
}

#[test]
fn untrusted_user_id_is_html_escaped() {
    let html = for_tenant(&p(), "t", "x", "<script>alert(1)</script>", TenantMembershipRole::Member, "tok-1");
    assert!(!html.contains("<script>"), "user_id must be escaped");
    assert!(html.contains("&lt;script&gt;"));
}

#[test]
fn confirm_form_carries_confirm_yes_hidden_field() {
    let html = for_tenant(&p(), "t", "x", "u", TenantMembershipRole::Member, "tok-1");
    assert!(html.contains(r#"name="confirm" value="yes""#));
}

#[test]
fn every_role_is_shown_as_its_word() {
    for (role, word) in [
        (TenantMembershipRole::Owner, "Owner"),
        (TenantMembershipRole::Admin, "Admin"),
        (TenantMembershipRole::Member, "Member"),
    ] {
        let html = for_tenant(&p(), "t", "x", "u", role, "tok-1");
        assert!(html.contains(&format!("Role being removed</th><td>{word}</td>")), "{role:?}");
    }
    for (role, word) in [(OrganizationRole::Admin, "Admin"), (OrganizationRole::Member, "Member")] {
        let html = for_organization(&p(), "o", "eng", "u", role, "tok-1");
        assert!(html.contains(&format!("Role being removed</th><td>{word}</td>")), "{role:?}");
    }
}
