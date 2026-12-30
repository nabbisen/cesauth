//! A page offers no control that could only be refused.

use super::common::*;
use super::super::affordances::Affordances;
use cesauth_core::authz::types::{RoleAssignment, Scope};
use cesauth_core::deletion::{DeletionRequest, DeletionStatus};
use cesauth_core::i18n::{lookup, Locale, MessageKey};

fn pending_deletion() -> DeletionRequest {
    DeletionRequest {
        id: "del-1".into(), user_id: "u-1".into(), tenant_id: tenant().id,
        requested_at: 1_700_000_000, requested_by: "u-1".into(), reason: None,
        scheduled_at: 1_700_000_100, executed_at: None, executed_by: None,
        cancelled_at: None, cancelled_by: None, status: DeletionStatus::Pending,
    }
}

fn deletion_page(aff: &Affordances) -> String {
    super::super::deletions::deletion_requests_page(
        &principal(), &tenant(), &[pending_deletion()], 1_700_000_000, "tok", aff)
}

#[test]
fn deletion_buttons_are_shown_with_the_permission() {
    let html = deletion_page(&Affordances { can_delete_user: true, ..Affordances::default() });
    assert!(html.contains("deletion-requests/del-1/cancel\""), "cancel form");
    assert!(html.contains("deletion-requests/del-1/execute\""), "execute form");
    assert!(!html.contains(lookup(MessageKey::TenantDeletionNoPermissionNotice, Locale::Ja)));
}

#[test]
fn without_the_permission_the_page_says_what_happens_instead() {
    let html = deletion_page(&Affordances::default());
    assert!(!html.contains("deletion-requests/del-1/cancel"), "no cancel form");
    assert!(!html.contains("deletion-requests/del-1/execute"), "no execute form");
    assert!(html.contains("u-1"), "the request is still listed");
    assert!(html.contains(lookup(MessageKey::TenantDeletionNoPermissionNotice, Locale::Ja)));
}

#[test]
fn a_grant_page_without_a_role_to_give_has_no_form() {
    use super::super::forms::role_assignment_grant::{grant_form, GrantInput};
    let u = user("u-alice", "Alice");
    let html = grant_form(&principal(), &tenant(), &GrantInput {
        subject_user: &u, available_roles: &[],
        role_id: "", scope_type: "", scope_id: "", expires_at: "", error: None, csrf: "tok",
    });
    assert!(html.contains(lookup(MessageKey::RoleGrantNoneAvailable, Locale::En)));
    assert!(!html.contains(r#"name="role_id""#) && !html.contains("Preview grant"));
}

#[test]
fn a_revoke_page_has_its_button_only_when_revoking_is_allowed() {
    use super::super::forms::role_assignment_revoke::{form_page, RevokeInput};
    let u = user("u-alice", "Alice");
    let a = RoleAssignment {
        id: "a-1".into(), user_id: "u-alice".into(), role_id: "r-reader".into(),
        scope: Scope::System, granted_by: "x".into(), granted_at: 0, expires_at: None,
    };
    let page = |error| form_page(&principal(), &tenant(), &RevokeInput {
        assignment: &a, subject_user: &u, role_label: "Reader (reader)", error, csrf: "tok",
    });
    assert!(page(None).contains("Preview revoke"));

    let refusal = lookup(MessageKey::RoleRevokeRefused, Locale::En);
    let refused = page(Some(refusal));
    assert!(refused.contains(refusal) && refused.contains("Reader (reader)"));
    assert!(!refused.contains("Preview revoke") && !refused.contains("name=\"csrf\""));
}

/// The route answers 400 without `user_id`, which it reads from the address.
#[test]
fn the_revoke_forms_post_to_an_address_the_route_accepts() {
    use super::super::forms::role_assignment_revoke::{form_page, preview_page, RevokeInput};
    let u = user("u-alice", "Alice");
    let a = RoleAssignment {
        id: "a-1".into(), user_id: "u-alice".into(), role_id: "r-reader".into(),
        scope: Scope::System, granted_by: "x".into(), granted_at: 0, expires_at: None,
    };
    let input = RevokeInput {
        assignment: &a, subject_user: &u, role_label: "Reader (reader)", error: None, csrf: "tok",
    };
    for html in [form_page(&principal(), &tenant(), &input), preview_page(&principal(), &tenant(), &input)] {
        assert!(html.contains(r#"action="/admin/t/acme/role_assignments/a-1/delete?user_id=u-alice""#), "{html}");
        assert!(!html.contains(r#"role_assignments/a-1/delete""#), "an address without user_id");
    }
}
